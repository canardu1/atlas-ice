package main

// The URLs attackers download from: found in what they type on any trap, also
// under encoding, told apart by what is known about them, and shared with
// URLhaus (abuse.ch) only when the operator picks them in a dossier. Nothing
// here ever connects to those URLs.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

var urlhausClient = &http.Client{Timeout: 15 * time.Second}

const (
	urlInfoMax = 2000 // URLs remembered, the latest
	urlMax     = 400  // characters: a longer one is left out, never cut
)

// urlNote is what is known about one URL, whoever used it.
type urlNote struct {
	Seen    string `json:"seen"`
	Hidden  bool   `json:"hidden,omitempty"`  // found under encoding
	Run     bool   `json:"run,omitempty"`     // a script runs what it downloads
	Checked string `json:"checked,omitempty"` // when URLhaus last answered
	Listed  string `json:"listed,omitempty"`  // online, offline or unknown, when URLhaus lists it
	Malware string `json:"malware,omitempty"` // its name for it
	Sent    string `json:"sent,omitempty"`

	// what the lab follows, see takedown.go
	First  string            `json:"first,omitempty"` // when an attacker first and last used it
	Used   string            `json:"used,omitempty"`
	Traps  []string          `json:"traps,omitempty"`
	IPs    []string          `json:"ips,omitempty"`    // who used it: their profiles are forgotten sooner
	Cmd    string            `json:"cmd,omitempty"`    // the command it was in
	Tried  string            `json:"tried,omitempty"`  // a question URLhaus did not answer
	Added  string            `json:"added,omitempty"`  // when URLhaus listed it
	LastOn string            `json:"lastOn,omitempty"` // and last saw it online
	Up     string            `json:"up,omitempty"`     // our last check that found it online
	Larted bool              `json:"larted,omitempty"` // the provider was told, says URLhaus
	Took   int               `json:"took,omitempty"`   // seconds from its listing to offline
	Told   map[string]string `json:"told,omitempty"`   // host, owner: when the operator wrote to them
	Nudge  string            `json:"nudge,omitempty"`  // the last of those mails
	Skip   string            `json:"skip,omitempty"`   // set aside: not malware
	Opened string            `json:"opened,omitempty"` // its encoding was opened in the lab
	Prize  []downPart        `json:"prize,omitempty"`  // its bounty, as it was on the day of the report
	Paid   string            `json:"paid,omitempty"`   // when the bounty was given
	Watch  string            `json:"watch,omitempty"`  // the operator saw it go dark
	Decide string            `json:"decide,omitempty"` // when the operator first reported it or set it aside
	Points int               `json:"points,omitempty"` // and what that paid
	Host   *urlHost          `json:"host,omitempty"`   // who hosts it

	Shots map[string]*urlShot `json:"shots,omitempty"` // spamhaus, netcraft: see shots.go

	layers []downLayer // what downLayers found in Cmd
	peeled bool
}

// urlView is one URL as the dossier shows it.
type urlView struct {
	URL     string `json:"url"`
	Label   string `json:"label"` // malware, suspicious or unclear
	Why     string `json:"why"`
	Hidden  bool   `json:"hidden"`
	Sent    string `json:"sent,omitempty"`
	CanSend bool   `json:"canSend"`
}

// shareable tells whether a URL is a real download worth reporting: http(s),
// a public host and a file to fetch.
func shareable(u string) bool {
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Hostname() == "" {
		return false
	}
	if net.ParseIP(pu.Hostname()) != nil {
		if a, ok := publicAddr(pu.Hostname()); !ok || cgnat.Contains(a) {
			return false
		}
	} else if !strings.Contains(pu.Hostname(), ".") {
		return false
	}
	base := pu.Path[strings.LastIndex(pu.Path, "/")+1:]
	return base != "" && len(base) < 120
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicURLs finds the http(s) URLs of a text, without those that point home.
func publicURLs(text string) []string {
	var out []string
	for _, u := range reURLFull.FindAllString(text, 40) {
		u = strings.TrimRight(u, ".,;)]}`")
		pu, err := url.Parse(u)
		if err != nil || len(u) > urlMax || pu.Hostname() == "" || pu.Hostname() == "localhost" {
			continue
		}
		if ip := net.ParseIP(pu.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified()) {
			continue
		}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

const reShell = `(?:sudo\s+)?(?:\S*/)?(?:(?:ba|da|a|z)?sh|python[\d.]*|perl)\b`

var (
	reURLSplit  = regexp.MustCompile(`[;\n]|&&|\|\|`)
	reURLPiped  = regexp.MustCompile(`^[^|]*\|\s*` + reShell)
	reURLSubst  = regexp.MustCompile(`(?:sh|eval|source)\s+(?:-c\s+)?["']?(?:\$\(|<\(|` + "`" + `)`)
	reURLOut    = regexp.MustCompile(`(?:\s-\w*[oO]\s*|>\s*)([^\s;|&>]+)`)
	reURLRunner = regexp.MustCompile(`(?:^|[\s(])(?:chmod\s+\S+|nohup|source|` + reShell + `)\s`)
	reURLTwice  = regexp.MustCompile(`\|\s*(?:ba)?sh\s*\|\s*(?:ba)?sh\b`)
)

// urlRuns tells whether a script runs what it downloads from u.
func urlRuns(text, u string) bool {
	names := []string{}
	if pu, err := url.Parse(u); err == nil {
		names = append(names, path.Base(pu.Path))
	}
	parts := reURLSplit.Split(text, -1)
	for _, s := range parts {
		before, after, ok := strings.Cut(s, u)
		if !ok {
			continue
		}
		if reURLPiped.MatchString(after) || reURLSubst.MatchString(before) {
			return true
		}
		for _, m := range reURLOut.FindAllStringSubmatch(s, 4) {
			names = append(names, path.Base(strings.Trim(m[1], `"')`)))
		}
	}
	for _, s := range parts {
		if !strings.Contains(s, "://") && slices.ContainsFunc(names, func(n string) bool { return runsFile(s, n) }) {
			return true
		}
	}
	return false
}

// runsFile tells whether one command starts the file called name.
func runsFile(cmd, name string) bool {
	if len(name) < 2 || name == "null" {
		if len(name) != 1 || strings.ContainsAny(name, "./-") {
			return false
		}
	}
	for i, w := range strings.Fields(cmd) {
		w = strings.Trim(w, `"'()&`)
		if path.Base(w) == name && (i == 0 && strings.Contains(w, "/") || reURLRunner.MatchString(cmd)) {
			return true
		}
	}
	return false
}

// urlsUnder finds the URLs of a text and of what is encoded in it.
func urlsUnder(text string) map[string]urlNote {
	out := map[string]urlNote{}
	for _, u := range publicURLs(text) {
		out[u] = urlNote{Run: urlRuns(text, u)}
	}
	if len(text) <= labPeelMax && labEncoded(text) {
		under := strings.TrimPrefix(labPeelAuto(text), text)
		for _, u := range publicURLs(under) {
			if _, plain := out[u]; !plain {
				// piped to a shell twice: the second one runs what was downloaded
				out[u] = urlNote{Hidden: true, Run: urlRuns(under, u) || reURLTwice.MatchString(text)}
			}
		}
	}
	return out
}

// seeURLs keeps the URLs of what ip typed on a trap. Caller holds b.mu.
func (b *brain) seeURLs(trap, ip, text string) {
	if ip == "" || b.allowed(ip) || trap == "smtp" || trap == "pop3" || trap == "imap" { // mail is full of links nobody downloads
		return
	}
	found := urlsUnder(text)
	if len(found) > 0 {
		b.profile(ip)
	}
	b.keepURLs(time.Now(), trap, ip, text, found)
}

// keepURLs books the URLs of a text typed at that time. From an attacker already
// forgotten it takes only what concerns URLs still known. Caller holds b.mu.
func (b *brain) keepURLs(at time.Time, trap, ip, text string, found map[string]urlNote) {
	p := b.S.Profiles[ip]
	if b.S.URLInfo == nil {
		b.S.URLInfo = map[string]*urlNote{}
	}
	now := at.UTC().Format(time.RFC3339)
	for u, n := range found {
		k := b.S.URLInfo[u]
		if p == nil && k == nil {
			continue
		}
		if p != nil {
			if p.URLs = addUnique(p.URLs, u, 20); !slices.Contains(p.URLs, u) {
				continue
			}
		}
		if k == nil {
			for len(b.S.URLInfo) >= urlInfoMax {
				old := "" // the oldest, a reported one only when there is nothing else
				for x, y := range b.S.URLInfo {
					if o := b.S.URLInfo[old]; o == nil || (y.reported() == "") != (o.reported() == "") && y.reported() == "" ||
						(y.reported() == "") == (o.reported() == "") && y.Seen < o.Seen {
						old = x
					}
				}
				delete(b.S.URLInfo, old)
			}
			k = &urlNote{Hidden: n.Hidden}
			b.S.URLInfo[u] = k
		}
		if k.Cmd == "" || n.Run && !k.Run {
			if c := downCmd(text, u); c != "" {
				k.Cmd, k.peeled = c, false
			}
		}
		if k.First == "" || now < k.First {
			k.First = now
		}
		k.Traps, k.IPs = addUnique(k.Traps, trap, 12), addUnique(k.IPs, ip, 1000)
		k.Seen, k.Used, k.Run = max(k.Seen, now), max(k.Used, now), k.Run || n.Run
	}
	if p == nil {
		return
	}
	for _, u := range p.URLs { // downloaded before, started now
		if k := b.S.URLInfo[u]; k != nil && !k.Run && !strings.Contains(text, "://") {
			if pu, err := url.Parse(u); err == nil && slices.ContainsFunc(reURLSplit.Split(text, -1), func(s string) bool { return runsFile(s, path.Base(pu.Path)) }) {
				k.Run = true
			}
		}
	}
}

// oldURLs goes once through the logs still on disk, for what was missed when it
// came in. Only attackers still remembered get anything.
func (b *brain) oldURLs() {
	type seen struct {
		at             time.Time
		trap, ip, text string
		found          map[string]urlNote
	}
	var all []seen
	labEachLog(b.cfg.BeelzebubLog, b.cfg.LuresLog, func(at time.Time, trap, ip, text string) {
		if trap == "smtp" || trap == "pop3" || trap == "imap" || len(all) >= 5000 {
			return
		}
		if f := urlsUnder(text); len(f) > 0 {
			all = append(all, seen{at, trap, ip, text, f})
		}
	})
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range all {
		if !b.allowed(s.ip) {
			b.keepURLs(s.at, s.trap, s.ip, s.text, s.found)
		}
	}
	b.bestiaryDirty = true
}

// Sites that host good and bad files alike: running one of theirs proves little.
var urlKnownSites = []string{"github.com", "githubusercontent.com", "gitlab.com", "debian.org", "ubuntu.com", "centos.org", "alpinelinux.org",
	"docker.com", "npmjs.org", "pypi.org", "pythonhosted.org", "golang.org", "go.dev", "google.com", "googleapis.com", "microsoft.com", "apache.org", "ipinfo.io", "ifconfig.me"}

func urlKnownSite(host string) bool {
	return slices.ContainsFunc(urlKnownSites, func(s string) bool { return host == s || strings.HasSuffix(host, "."+s) })
}

// urlViews says what is known about each URL of an attacker. Caller holds b.mu.
func (b *brain) urlViews(p *Profile) []urlView {
	out := []urlView{}
	if p == nil {
		return out
	}
	for _, u := range p.URLs {
		n := urlNote{}
		if k := b.S.URLInfo[u]; k != nil {
			n = *k
		}
		host := ""
		if pu, err := url.Parse(u); err == nil {
			host = strings.ToLower(pu.Hostname())
		}
		v := urlView{URL: u, Hidden: n.Hidden, Sent: n.Sent, Label: "unclear"}
		switch {
		case n.Listed != "":
			v.Label, v.Why = "malware", "URLhaus lists it"
			if n.Malware != "" {
				v.Why += " as " + n.Malware
			}
			v.Why += map[string]string{"online": ", still active", "offline": ", no longer active"}[n.Listed] + "."
		case urlKnownSite(host):
			v.Why = "A well-known site, with good and bad files: look at it first."
		case n.Run:
			v.Label, v.Why = "suspicious", "The script downloads it and runs it."
		case net.ParseIP(host) != nil:
			v.Label, v.Why = "suspicious", "A file on a bare IP address, with no name."
		default:
			v.Why = "Nothing here says what it is."
		}
		if n.Listed == "" {
			if n.Checked == "" {
				v.Why += " Not checked with URLhaus: not checked is not clean."
			} else {
				v.Why += " URLhaus does not list it, which does not prove it is safe."
			}
		}
		if n.Listed == "" && n.Sent == "" && !n.fresh(time.Now()) {
			v.Why += " Not used in the last 48 hours: too old for URLhaus, which takes only what still works."
		}
		v.CanSend = n.canSend(u, time.Now())
		out = append(out, v)
	}
	return out
}

// checkURLhaus asks URLhaus, on a click, what it knows of an attacker's URLs.
// The question goes to abuse.ch, never to the host of the URL.
func (b *brain) checkURLhaus(ctx context.Context, ip string) error {
	b.mu.Lock()
	key, p := b.cfg.URLhausKey, b.findProfile(ip)
	var todo []string
	if p != nil {
		for _, u := range p.URLs {
			if shareable(u) {
				todo = append(todo, u)
			}
		}
	}
	b.mu.Unlock()
	if key == "" {
		return errNoKey
	}
	if len(todo) == 0 {
		return errors.New("no public download URL to check")
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	failed := 0
	var last error
	for _, u := range todo {
		if _, err := b.downAsk(ctx, u); err != nil {
			failed, last = failed+1, err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d not checked: %w", failed, len(todo), last)
	}
	return nil
}

// urlAnswer is what URLhaus knows of one URL. Listed is empty when it does not
// know it, or online, offline or unknown.
type urlAnswer struct {
	Listed, Malware, Added, LastOn string
	Larted                         bool
	Took                           int
}

// hausTime reads the dates of URLhaus, "" when there is none.
func hausTime(s string) string {
	t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSuffix(strings.TrimSpace(s), " UTC"))
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func lookURLhaus(ctx context.Context, u, key string) (urlAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, env("URLHAUS_API", "https://urlhaus-api.abuse.ch/v1/")+"url/", strings.NewReader(url.Values{"url": {u}}.Encode()))
	if err != nil {
		return urlAnswer{}, err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	req.Header.Set("Auth-Key", key)
	resp, err := urlhausClient.Do(req)
	if err != nil {
		return urlAnswer{}, errors.New("URLhaus did not answer")
	}
	defer resp.Body.Close()
	var j struct {
		Query    string `json:"query_status"`
		Status   string `json:"url_status"`
		Added    string `json:"date_added"`
		LastOn   string `json:"last_online"`
		Larted   any    `json:"larted"`                // "true" today, written as text
		Took     any    `json:"takedown_time_seconds"` // a number, or nothing
		Payloads []struct {
			Signature string `json:"signature"`
		} `json:"payloads"`
	}
	bad := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&j)
	switch {
	case resp.StatusCode == 200 && j.Query == "no_results":
		return urlAnswer{}, nil
	case resp.StatusCode != 200 || bad != nil || j.Query != "ok":
		return urlAnswer{}, fmt.Errorf("URLhaus answered %d %s", resp.StatusCode, cut(j.Query, 60))
	}
	a := urlAnswer{Listed: j.Status, Added: hausTime(j.Added), LastOn: hausTime(j.LastOn), Larted: fmt.Sprint(j.Larted) == "true"}
	if a.Listed != "online" && a.Listed != "offline" {
		a.Listed = "unknown"
	}
	if n, ok := j.Took.(float64); ok && n > 0 {
		a.Took = int(n)
	}
	for _, x := range j.Payloads {
		if x.Signature != "" {
			a.Malware = cut(x.Signature, 40)
			break
		}
	}
	return a, nil
}

// reportURLhaus submits the URLs picked in a dossier: never automatically, each
// one once, and only after asking URLhaus again. It returns those that went out
// with what URLhaus said, which its documentation does not describe.
func (b *brain) reportURLhaus(ip string, urls []string) ([]string, string, error) {
	b.mu.Lock()
	var mine []string
	if p := b.findProfile(ip); p != nil {
		for _, u := range p.URLs {
			if slices.Contains(urls, u) {
				mine = append(mine, u)
			}
		}
	}
	b.mu.Unlock()
	sent, said, err := b.sendURLs(context.Background(), mine)
	if len(sent) > 0 {
		b.mu.Lock()
		b.eventK(3, ip, fmt.Sprintf("sent %d download URL(s) to URLhaus", len(sent)), "report")
		b.mu.Unlock()
	}
	return sent, said, err
}

func postURLhaus(urls []string, key string) (string, error) {
	type one struct {
		URL    string `json:"url"`
		Threat string `json:"threat"`
	}
	list := []one{}
	for _, u := range urls {
		list = append(list, one{u, "malware_download"})
	}
	// anonymous hides the account's name from the public page of the URL
	body, _ := json.Marshal(map[string]any{"anonymous": "1", "submission": list})
	req, err := http.NewRequest(http.MethodPost, env("URLHAUS_URL", "https://urlhaus.abuse.ch/api/"), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Auth-Key", key)
	resp, err := urlhausClient.Do(req)
	if err != nil {
		return "", errors.New("URLhaus did not answer")
	}
	defer resp.Body.Close()
	said, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	text := cut(strings.Join(strings.Fields(string(said)), " "), 200)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("URLhaus answered %d %s", resp.StatusCode, text)
	}
	return text, nil
}
