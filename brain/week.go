package main

// Weekly stats for the trap report: what each decoy caught this ISO week (UTC).
// Kept in its own file (week.json) so state.json stays small. Every map is capped.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	capIPs       = 20000
	capTrapIPs   = 5000
	capCmds      = 2000
	capMisses    = 500
	capSamples   = 50
	capSessions  = 20000
	capLogins    = 2000
	maxItemChars = 120
)

type TrapWeek struct {
	Hits    int             `json:"hits"`
	IPs     map[string]bool `json:"ips"`
	Bans    int             `json:"bans"`
	Seconds float64         `json:"seconds"`
}

type Week struct {
	ID          string                     `json:"id"`
	From        time.Time                  `json:"from"`
	Conns       int                        `json:"conns"`
	Bans        int                        `json:"bans"`
	Reports     int                        `json:"reports"` // sent to AbuseIPDB
	Sessions    int                        `json:"sessions"`
	Seconds     float64                    `json:"seconds"`
	IPs         map[string]bool            `json:"ips"`
	Countries   map[string]int             `json:"countries"`
	Traps       map[string]*TrapWeek       `json:"traps"`
	SessionCmds []int                      `json:"sessionCmds"`
	SessionSecs []float64                  `json:"sessionSecs"`
	LastCmds    map[string]int             `json:"lastCmds"`
	Cmds        map[string]int             `json:"cmds"`
	Misses      map[string]int             `json:"misses"`             // web paths nothing answered
	AIPages     map[string]int             `json:"aiPages,omitempty"`  // web paths the AI answered
	Answered    map[string]int             `json:"answered,omitempty"` // web paths with a fixed answer or the tarpit
	Samples     map[string]map[string]int  `json:"samples"`
	AI          map[string]int             `json:"ai"`
	IntentIPs   map[string]map[string]bool `json:"intentIps"`
	LoginTries  int                        `json:"loginTries"`
	Logins      map[string]int             `json:"logins"` // "user / password"
	Users       map[string]int             `json:"users"`
	Passwords   map[string]int             `json:"passwords"`
	Keys        map[string]*KeyWeek        `json:"keys,omitempty"`       // planted SSH keys by fingerprint
	AIProbes    map[string]int             `json:"aiProbes,omitempty"`   // MCP and LLM API requests, by path
	AIProbeIPs  map[string]bool            `json:"aiProbeIps,omitempty"` // who sent them
}

// weekStart is Monday 00:00 UTC of t's ISO week.
func weekStart(t time.Time) time.Time {
	t = t.UTC()
	d := (int(t.Weekday()) + 6) % 7
	return time.Date(t.Year(), t.Month(), t.Day()-d, 0, 0, 0, 0, time.UTC)
}

func newWeek(t time.Time) *Week {
	id, _ := weekKey(t.UTC())
	w := &Week{ID: id, From: weekStart(t)}
	w.init()
	return w
}

// init fills nil maps, so a week read from an older or partial file is usable.
func (w *Week) init() {
	if w.IPs == nil {
		w.IPs = map[string]bool{}
	}
	if w.Countries == nil {
		w.Countries = map[string]int{}
	}
	if w.Traps == nil {
		w.Traps = map[string]*TrapWeek{}
	}
	for _, tw := range w.Traps {
		if tw.IPs == nil {
			tw.IPs = map[string]bool{}
		}
	}
	if w.LastCmds == nil {
		w.LastCmds = map[string]int{}
	}
	if w.Cmds == nil {
		w.Cmds = map[string]int{}
	}
	if w.Misses == nil {
		w.Misses = map[string]int{}
	}
	if w.AIPages == nil {
		w.AIPages = map[string]int{}
	}
	if w.Answered == nil {
		w.Answered = map[string]int{}
	}
	if w.Samples == nil {
		w.Samples = map[string]map[string]int{}
	}
	if w.AI == nil {
		w.AI = map[string]int{}
	}
	if w.IntentIPs == nil {
		w.IntentIPs = map[string]map[string]bool{}
	}
	if w.Logins == nil {
		w.Logins = map[string]int{}
	}
	if w.Users == nil {
		w.Users = map[string]int{}
	}
	if w.Passwords == nil {
		w.Passwords = map[string]int{}
	}
	if w.AIProbes == nil {
		w.AIProbes = map[string]int{}
	}
	if w.AIProbeIPs == nil {
		w.AIProbeIPs = map[string]bool{}
	}
	if w.Keys == nil {
		w.Keys = map[string]*KeyWeek{}
	}
	for _, k := range w.Keys {
		if k.IPs == nil {
			k.IPs = map[string]bool{}
		}
	}
}

func bumpCap(m map[string]int, k string, max int) {
	if _, ok := m[k]; ok || len(m) < max {
		m[k]++
	}
}

// orMore writes how many different things a capped list holds: once it is full, the
// week had at least that many.
func orMore(n, max int) string {
	if n < max {
		return fmt.Sprint(n)
	}
	return commas(n) + " or more"
}

func addCap(m map[string]bool, k string, max int) {
	if !m[k] && len(m) < max {
		m[k] = true
	}
}

var (
	reSpaces = regexp.MustCompile(`\s+`)
	reCmdIP  = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	reLongN  = regexp.MustCompile(`\d{5,}`)
)

func cutChars(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

// normCmd groups commands that differ only by addresses or long numbers.
func normCmd(c string) string {
	c = strings.TrimSpace(reSpaces.ReplaceAllString(c, " "))
	c = reCmdIP.ReplaceAllString(c, "<ip>")
	c = reLongN.ReplaceAllString(c, "<n>")
	return cutChars(c, maxItemChars)
}

func (w *Week) trap(id string) *TrapWeek {
	tw := w.Traps[id]
	if tw == nil {
		tw = &TrapWeek{IPs: map[string]bool{}}
		w.Traps[id] = tw
	}
	return tw
}

func (w *Week) hit(trap, ip string, sec float64) {
	tw := w.trap(trap)
	tw.Hits++
	tw.Seconds += sec
	w.Seconds += sec
	if ip != "" {
		addCap(tw.IPs, ip, capTrapIPs)
		addCap(w.IPs, ip, capIPs)
	}
}

func (w *Week) trapBan(trap string) {
	if trap != "" {
		w.trap(trap).Bans++
	}
}

func (w *Week) session(cmds int, secs float64, last string) {
	if len(w.SessionCmds) < capSessions {
		w.SessionCmds = append(w.SessionCmds, cmds)
		w.SessionSecs = append(w.SessionSecs, secs)
	}
	if last = normCmd(last); last != "" {
		bumpCap(w.LastCmds, last, capCmds)
	}
}

// login counts a username and password a bot tried on the fake SSH or Telnet.
func (w *Week) login(user, pass string) {
	if protocolNoise(user) || protocolNoise(pass) || strings.Contains(pass, threadHidden) {
		return
	}
	w.LoginTries++
	user, pass = cutChars(user, maxItemChars), cutChars(pass, maxItemChars)
	if pass == "" {
		pass = "(empty)"
	}
	bumpCap(w.Logins, user+" / "+pass, capLogins)
	bumpCap(w.Users, user, capLogins)
	bumpCap(w.Passwords, pass, capLogins)
}

func (w *Week) cmd(c string) {
	if c = normCmd(c); c != "" {
		bumpCap(w.Cmds, c, capCmds)
	}
}

// miss counts a web path no bait offers, by who answered it: "fixed", "tarpit",
// "ai", or anything else for nobody.
func (w *Week) miss(by, path string) {
	m := w.Misses
	switch by {
	case "ai":
		m = w.AIPages
	case "fixed", "tarpit":
		m = w.Answered
	}
	path, _, _ = strings.Cut(path, "?")
	if path = cutChars(strings.TrimSpace(path), maxItemChars); path != "" {
		bumpCap(m, path, capMisses)
	}
}

func (w *Week) sample(kind, v string) {
	if v = cutChars(strings.TrimSpace(v), maxItemChars); v == "" {
		return
	}
	m := w.Samples[kind]
	if m == nil {
		m = map[string]int{}
		w.Samples[kind] = m
	}
	bumpCap(m, v, capSamples)
}

func (w *Week) ai(kind string) { w.AI[kind]++ }

func (b *brain) weekLoad() {
	b.seen = Seen{}
	readJSON(filepath.Join(b.cfg.DataDir, "seen.json"), &b.seen)
	var pw Week
	if readJSON(filepath.Join(b.cfg.DataDir, "week-prev.json"), &pw); pw.ID != "" {
		pw.init()
		b.prevWk = &pw
	}
	var w Week
	readJSON(filepath.Join(b.cfg.DataDir, "week.json"), &w)
	if w.ID == "" {
		b.wk = newWeek(time.Now())
		return
	}
	w.init()
	b.wk = &w
}

func (b *brain) weekSave() {
	writeJSON(filepath.Join(b.cfg.DataDir, "week.json"), b.wk)
	writeJSON(filepath.Join(b.cfg.DataDir, "seen.json"), b.seen)
	if b.prevWk != nil {
		writeJSON(filepath.Join(b.cfg.DataDir, "week-prev.json"), b.prevWk)
	}
}

// weekLure records the samples and AI signals of one decoy event.
// muteWeek keeps an allowed IP (the owner's own tests) out of the weekly statistics: it
// swaps in a scratch week until the returned func restores the real one. The IP still
// shows on the dashboard. Call with b.mu held, and restore before unlocking:
// defer b.muteWeek(ip)() after the deferred unlock.
func (b *brain) muteWeek(ip string) func() {
	if !b.allowed(ip) {
		return func() {}
	}
	real := b.wk
	b.wk = newWeek(time.Now())
	return func() { b.wk = real }
}

func (b *brain) weekLure(ev, d string) {
	switch ev {
	case "docker/pull", "docker/create":
		b.wk.sample("image", d)
	case "redis/payload":
		b.wk.sample("redis", d)
	case "ollama/prompt":
		b.wk.sample("prompt", d)
		b.wk.ai("prompt")
	case "canary/checkin":
		b.wk.ai("checkin")
	case "burner/step":
		b.wk.ai("burner")
	case "gateway/key":
		b.wk.ai("gatewaykey")
	case "pulsar/upload", "pulsar/delete", "pulsar/write":
		b.wk.sample("pulsar", d)
	case "weblogic/exploit":
		b.wk.sample("weblogic", d)
	case "btc/heist":
		b.wk.sample("btc", d)
	case "galah/req":
		b.wk.sample("galah", d)
	case "gopot/http", "gopot/ftp":
		b.wk.sample("gopot", d)
	case "smtp/relay", "smtp/accept":
		b.wk.sample("mail", d)
	case "ftp/put", "imap/append":
		b.wk.sample("mail", d)
	case "adb/exec":
		b.wk.sample("adb", d)
	}
}

const reportsKeep = 26

var reWeekID = regexp.MustCompile(`^\d{4}-W\d{2}$`)

type reportInfo struct {
	ID       string    `json:"id"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

func (b *brain) reportsDir() string { return filepath.Join(b.cfg.DataDir, "reports") }

func (w *Week) empty() bool {
	return w.Conns+w.Sessions+len(w.Misses)+len(w.AIPages)+len(w.Answered)+w.decoyHits() == 0
}

// meta is the report header and provider table. Caller holds b.mu.
func (b *brain) meta(w *Week) reportMeta {
	rows, missing := b.providers(w.IPs)
	return reportMeta{Node: b.cfg.NodeName, Version: version, From: w.From, To: w.From.AddDate(0, 0, 7), Providers: rows, NoLookup: missing, CountryGaps: b.countryGaps(w.IPs)}
}

// weekTick closes the stored week once a new ISO week has begun: it writes the
// report (only if the week saw anything), remembers what was seen and starts over.
// Caller holds b.mu.
func (b *brain) weekTick(now time.Time) {
	id, _ := weekKey(now.UTC())
	if b.wk.ID == id {
		return
	}
	if !b.wk.empty() {
		dir := b.reportsDir()
		_ = os.MkdirAll(dir, 0o750)
		md := renderReport(b.wk, b.prevWk, b.seen, b.families, b.meta(b.wk))
		tmp := filepath.Join(dir, b.wk.ID+".md.tmp")
		if os.WriteFile(tmp, []byte(md), 0o640) == nil {
			_ = os.Rename(tmp, filepath.Join(dir, b.wk.ID+".md"))
		}
		rotateReports(dir, reportsKeep)
		_, wn := weekKey(b.wk.From)
		b.seen.absorb(b.wk, wn)
		b.prevWk = b.wk
	}
	b.wk = newWeek(now)
	_ = os.MkdirAll(b.cfg.DataDir, 0o750)
	b.weekSave()
}

// reportNow renders the week in progress without closing it.
func (b *brain) reportNow() string {
	m := b.meta(b.wk)
	m.To = time.Now().UTC()
	return renderReport(b.wk, b.prevWk, b.seen, b.families, m)
}

func rotateReports(dir string, keep int) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range ents {
		if id, ok := strings.CutSuffix(e.Name(), ".md"); ok && reWeekID.MatchString(id) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > keep {
		_ = os.Remove(filepath.Join(dir, names[0]))
		names = names[1:]
	}
}

// reportList returns the stored reports, newest first.
func (b *brain) reportList() []reportInfo {
	ents, _ := os.ReadDir(b.reportsDir())
	out := []reportInfo{}
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".md")
		if !ok || !reWeekID.MatchString(id) {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out = append(out, reportInfo{ID: id, Size: fi.Size(), Modified: fi.ModTime().UTC()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

var reProtoNoise = regexp.MustCompile(`(?i)xmlns|://|^(GET|POST|HEAD|PUT|OPTIONS|CONNECT) /|HTTP/1\.|<\?xml|[\x00-\x08\x0a-\x1f\x7f]|\t`)

// protocolNoise reports a "username" or "password" that is really a piece of
// another protocol (HTTP, SOAP, binary) sent to a login prompt.
func protocolNoise(s string) bool { return reProtoNoise.MatchString(s) }
