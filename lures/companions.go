package main

// Optional companion honeypots behind the bait web server. They listen on
// 127.0.0.1 only; the bait server hands them what its own decoys don't answer.
//
// Galah (0x4D31/galah) asks an LLM for a believable answer to a path no decoy
// knows. Every new path costs one LLM call, so the gate below caps new paths per
// day and per IP; a path already sent is free, because Galah answers it from its
// own cache (keyed on the URL) for galahCacheTTL.

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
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
func companionProxy(target, header string, timeout time.Duration) http.Handler {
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
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server") // the bait server already wears Apache's
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) { http.NotFound(w, r) },
	}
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
}

// GALAH_URL empty: no Galah, unknown paths stay a 404.
func loadCompanions() companions {
	var c companions
	if g := companionProxy(env("GALAH_URL", ""), "X-Atlas-Client", 60*time.Second); g != nil {
		c.galah = g
		c.galahGate = newGalahGate(envInt("GALAH_DAILY", 200), envInt("GALAH_IP_DAILY", 20))
	}
	return c
}

// miss serves a path no decoy answered. It reports whether a companion took it.
func (c companions) miss(w http.ResponseWriter, r *http.Request, ip string) bool {
	if c.galah != nil && c.galahGate.allow(ip, r.URL.RequestURI(), time.Now()) {
		c.galah.ServeHTTP(w, r)
		return true
	}
	return false
}
