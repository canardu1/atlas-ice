package main

// Weekly stats for the trap report: what each decoy caught this ISO week (UTC).
// Kept in its own file (week.json) so state.json stays small. Every map is capped.

import (
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	capIPs       = 20000
	capTrapIPs   = 5000
	capCmds      = 2000
	capMisses    = 500
	capSamples   = 50
	capSessions  = 5000
	maxItemChars = 120
)

type TrapWeek struct {
	Hits    int             `json:"hits"`
	IPs     map[string]bool `json:"ips"`
	Bans    int             `json:"bans"`
	Seconds float64         `json:"seconds"`
}

type Week struct {
	ID          string                    `json:"id"`
	From        time.Time                 `json:"from"`
	Conns       int                       `json:"conns"`
	Bans        int                       `json:"bans"`
	Sessions    int                       `json:"sessions"`
	Seconds     float64                   `json:"seconds"`
	IPs         map[string]bool           `json:"ips"`
	Countries   map[string]int            `json:"countries"`
	Traps       map[string]*TrapWeek      `json:"traps"`
	SessionCmds []int                     `json:"sessionCmds"`
	SessionSecs []float64                 `json:"sessionSecs"`
	LastCmds    map[string]int            `json:"lastCmds"`
	Cmds        map[string]int            `json:"cmds"`
	Misses      map[string]int            `json:"misses"`
	Samples     map[string]map[string]int `json:"samples"`
	AI          map[string]int            `json:"ai"`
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
	if w.Samples == nil {
		w.Samples = map[string]map[string]int{}
	}
	if w.AI == nil {
		w.AI = map[string]int{}
	}
}

func bumpCap(m map[string]int, k string, max int) {
	if _, ok := m[k]; ok || len(m) < max {
		m[k]++
	}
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

func (w *Week) cmd(c string) {
	if c = normCmd(c); c != "" {
		bumpCap(w.Cmds, c, capCmds)
	}
}

func (w *Week) miss(path string) {
	path, _, _ = strings.Cut(path, "?")
	if path = cutChars(strings.TrimSpace(path), maxItemChars); path != "" {
		bumpCap(w.Misses, path, capMisses)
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
	var w Week
	readJSON(filepath.Join(b.cfg.DataDir, "week.json"), &w)
	if w.ID == "" {
		b.wk = newWeek(time.Now())
		return
	}
	w.init()
	b.wk = &w
}

func (b *brain) weekSave() { writeJSON(filepath.Join(b.cfg.DataDir, "week.json"), b.wk) }

// weekLure records the samples and AI signals of one decoy event.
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
	}
}
