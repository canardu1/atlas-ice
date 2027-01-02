package main

// Optional companion honeypots behind the bait web server. They listen on
// 127.0.0.1 only; the bait server hands them what its own decoys don't answer.
//
// Galah (0x4D31/galah) asks an LLM for a believable answer to a path no decoy
// knows. Every new path costs one LLM call, so the gate below caps new paths per
// day and per IP; a path already sent is free, because Galah answers it from its
// own cache (keyed on the URL) for galahCacheTTL.
//
// go-pot (ryanolee/go-pot) takes the secrets files our bait files don't cover
// (.env variants, configs, archives, keys) and streams fake secrets at a few
// bytes a second, for as long as the bot keeps reading. Our own bait files, with
// the canary keys, are served before any of this.

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Must match --cache-duration in systemd/atlas-ice-galah.service (hours).
const galahCacheTTL = 720 * time.Hour

const galahSeenMax = 50000

type galahGate struct {
	mu      sync.Mutex
	day     string
	total   int
	perIP   map[string]int
	seen    map[string]time.Time
	daily   int
	ipDaily int
}

func newGalahGate(daily, ipDaily int) *galahGate {
	return &galahGate{daily: daily, ipDaily: ipDaily, perIP: map[string]int{}, seen: map[string]time.Time{}}
}

// allow says whether this request may go to Galah, and books it if it is new.
func (g *galahGate) allow(ip, key string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d := now.UTC().Format("2006-01-02"); d != g.day {
		g.day, g.total, g.perIP = d, 0, map[string]int{}
	}
	if t, ok := g.seen[key]; ok && now.Sub(t) < galahCacheTTL {
		return true
	}
	if g.total >= g.daily || g.perIP[ip] >= g.ipDaily {
		return false
	}
	if len(g.seen) >= galahSeenMax {
		for k, t := range g.seen {
			if now.Sub(t) >= galahCacheTTL {
				delete(g.seen, k)
			}
		}
		if len(g.seen) >= galahSeenMax { // forgetting only means paying again: safe
			g.seen = map[string]time.Time{}
		}
	}
	g.total++
	g.perIP[ip]++
	g.seen[key] = now
	return true
}

// companionProxy forwards to a local companion. The real client goes in header
// (Galah: X-Atlas-Client, read by patches/galah; go-pot: X-Forwarded-For, trusted
// from 127.0.0.1 only). Any error looks like the plain 404 the bait server gives.
func companionProxy(target, header string, timeout time.Duration, flush time.Duration) http.Handler {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Del("X-Atlas-Client") // never pass on the attacker's own claim
			pr.Out.Header.Set(header, clientIP(pr.In))
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			ResponseHeaderTimeout: timeout,
			MaxIdleConnsPerHost:   8,
			DisableCompression:    true, // or a false gzip breaks here, before plainBody sees it
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server") // the bait server already wears Apache's
			plainBody(resp)
			if header == "X-Atlas-Client" {
				return honestPage(resp)
			}
			return nil
		},
		ErrorHandler:  func(w http.ResponseWriter, r *http.Request, _ error) { notFound(w, r) },
		FlushInterval: flush,
	}
}

// plainBody takes away a Content-Encoding the body does not have: the model
// behind Galah writes "gzip" over plain text, and the visitor sees nothing.
func plainBody(resp *http.Response) {
	enc := resp.Header.Get("Content-Encoding")
	if enc == "" {
		return
	}
	if strings.EqualFold(enc, "gzip") {
		br := bufio.NewReader(resp.Body)
		resp.Body = struct {
			io.Reader
			io.Closer
		}{br, resp.Body}
		if two, _ := br.Peek(2); len(two) == 2 && two[0] == 0x1f && two[1] == 0x8b {
			return
		}
	}
	resp.Header.Del("Content-Encoding")
}

func envInt(k string, d int) int {
	if n, err := strconv.Atoi(env(k, "")); err == nil && n > 0 {
		return n
	}
	return d
}

type companions struct {
	galah     http.Handler
	galahGate *galahGate
	gopot     http.Handler
}

// GALAH_URL empty: no Galah, unknown paths stay a 404.
func loadCompanions() companions {
	var c companions
	if g := companionProxy(env("GALAH_URL", ""), "X-Atlas-Client", 60*time.Second, 0); g != nil {
		c.galah = g
		c.galahGate = newGalahGate(envInt("GALAH_DAILY", 200), envInt("GALAH_IP_DAILY", 20))
	}
	// go-pot trusts X-Forwarded-For from 127.0.0.1 only (config/gopot.yml);
	// flush at once, or the drip would pile up in our buffer
	if g := companionProxy(env("GOPOT_URL", ""), "X-Forwarded-For", 30*time.Second, -1); g != nil {
		c.gopot = g
	}
	return c
}

// miss serves a path no decoy answered. It reports whether a companion took it,
// and then tells note who answered.
func (c companions) miss(w http.ResponseWriter, r *http.Request, ip string, note func(by string)) bool {
	if c.gopot != nil && secretPath(r.URL.Path) {
		c.gopot.ServeHTTP(&answerNote{ResponseWriter: w, r: r, by: "tarpit", note: note}, r)
		return true
	}
	if c.galah != nil && c.galahGate.allow(ip, r.URL.RequestURI(), time.Now()) {
		c.galah.ServeHTTP(&answerNote{ResponseWriter: w, r: r, by: "ai", note: note}, r)
		return true
	}
	return false
}

// answerNote waits for the status of a companion's answer: a 404, from a model that
// says so or from a companion that is down, leaves the path unanswered. The proxy
// also writes a 404 when the visitor leaves first: that one counts as answered. It
// notes at the status line, because the tarpit's body can drip for a very long time.
type answerNote struct {
	http.ResponseWriter
	r     *http.Request
	by    string
	note  func(by string)
	noted bool
}

func (a *answerNote) WriteHeader(code int) {
	if !a.noted && code >= http.StatusOK {
		a.noted = true
		if code == http.StatusNotFound && a.r.Context().Err() == nil {
			a.note("path")
		} else {
			a.note(a.by)
		}
	}
	a.ResponseWriter.WriteHeader(code)
}

// Unwrap lets the proxy flush the drip through to the visitor.
func (a *answerNote) Unwrap() http.ResponseWriter { return a.ResponseWriter }

var (
	reSecretExt  = regexp.MustCompile(`(?i)\.(env|sql|bak|old|orig|save|swp|backup|dump|zip|tar|tgz|gz|bz2|xz|7z|rar|sqlite3?|db|mdb|pem|key|p12|pfx|jks|kdbx|ppk|json|ya?ml|ini|conf|cfg|properties|toml|npmrc|pypirc|netrc|htpasswd)$`)
	reSecretName = regexp.MustCompile(`(?i)^(\.env.*|id_(rsa|dsa|ecdsa|ed25519)|credentials|secrets?|\.htpasswd|\.git-credentials|\.dockercfg|config)$`)
	reSecretDir  = regexp.MustCompile(`(?i)/\.(git|svn|hg|aws|ssh|docker|kube|gcloud|azure)/`)
)

// secretPath says whether a path looks like a secrets file a thief fetches.
func secretPath(p string) bool {
	if reSecretDir.MatchString(p + "/") {
		return true
	}
	base := path.Base(p)
	if base == "/" || base == "." || strings.HasSuffix(p, "/") {
		return false
	}
	return reSecretName.MatchString(base) || reSecretExt.MatchString(base)
}
