package main

import (
	"sort"
	"strings"
	"time"
)

// Live view of the fake shell for the private dashboard: who is inside right now and
// what they type, as it happens, plus who the last finished session was.

// liveQuiet is how long one-off commands of an IP (ssh host 'cmd') keep showing as a
// live session after the last one.
const liveQuiet = 2 * time.Minute

type LiveSession struct {
	ID       string   `json:"id"`
	IP       string   `json:"ip"`
	Country  string   `json:"country"`
	CC       string   `json:"cc"`
	Client   string   `json:"client,omitempty"`
	Start    string   `json:"start"`
	Last     string   `json:"last"`
	Cmds     []Cmd    `json:"cmds"`
	Total    int      `json:"total,omitempty"` // commands typed when more than len(Cmds) were kept
	OneOff   bool     `json:"oneOff,omitempty"`
	Intents  []string `json:"intents"`
	Proto    string   `json:"proto,omitempty"`
	Idle     bool     `json:"idle,omitempty"`     // quiet for a while: not counted in "inside"
	Human    bool     `json:"human,omitempty"`    // looks like a person, not a bot
	HumanWhy []string `json:"humanWhy,omitempty"` // why we think so
	Ban      *banStat `json:"ban,omitempty"`
	At       string   `json:"at,omitempty"` // user@host while on the second fake server
}

// outMax is the most bytes of one command's output kept for the live view, the
// dossier and the replays; sessionOutMax the most a whole session may keep. Zero
// (tests that build a bare config) means the same default loadConfig applies.
func (b *brain) outMax() int {
	if b.cfg.OutMax > 0 {
		return b.cfg.OutMax
	}
	return 128 << 10
}

func (b *brain) sessionOutMax() int {
	if b.cfg.SessionOutMax > 0 {
		return b.cfg.SessionOutMax
	}
	return 512 << 10
}

// keepOut saves at most outMax bytes of a command's output and at most what is
// left of the session's output budget (*used is updated), preferring to stop at
// a line boundary so nothing is stored mid-line. The second return says part of
// the output was dropped.
func (b *brain) keepOut(out string, used *int) (string, bool) {
	trunc := false
	if len(out) > b.outMax() {
		trunc = true
		out = cutAtLine(out, b.outMax())
	}
	if left := b.sessionOutMax() - *used; len(out) > left {
		trunc = true
		if left < 16 { // a few bytes left: better an explicit cut flag than a stray "u"
			left = 0
		}
		out = cutAtLine(out, left)
	}
	*used += len(out)
	return out, trunc
}

// cutAtLine trims s to at most n bytes, stopping at the last newline when it can.
func cutAtLine(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if i := strings.LastIndexByte(s[:n], '\n'); i > 0 {
		return s[:i]
	}
	return s[:n]
}

type ReplayInfo struct {
	IP      string   `json:"ip"`
	Country string   `json:"country"`
	CC      string   `json:"cc"`
	Client  string   `json:"client,omitempty"`
	Start   string   `json:"start"`
	End     string   `json:"end"`
	Cmds    int      `json:"cmds"`
	OneOff  bool     `json:"oneOff,omitempty"`
	Intents []string `json:"intents"`
	Banned  bool     `json:"banned"`
}

// replayInfoView is the last session's summary, with whether its IP is banned now; the
// public one has the IP masked and no SSH client. Call with b.mu held.
func (b *brain) replayInfoView(public bool) *ReplayInfo {
	if b.S.ReplayInfo == nil {
		return nil
	}
	r := *b.S.ReplayInfo
	r.Banned = b.banned[r.IP] || b.pushed[r.IP]
	if public {
		r.IP, r.Client = maskIP(r.IP), ""
	}
	return &r
}

const liveCmds = 40 // commands kept per live session

func lastN(c []Cmd, n int) []Cmd {
	if len(c) > n {
		c = c[len(c)-n:]
	}
	return append([]Cmd{}, c...) // never nil: the page reads .length
}

func (b *brain) where(ip string) (string, string) {
	if p := b.findProfile(ip); p != nil {
		return p.Country, p.CC
	}
	return "", ""
}

func (b *brain) clientOf(ip, seen string) string {
	if seen != "" {
		return seen
	}
	if p := b.findProfile(ip); p != nil {
		return p.Client
	}
	return ""
}

// liveView lists the sessions open now, oldest first. Call with b.mu held.
func (b *brain) liveView() []LiveSession {
	out := []LiveSession{}
	now := time.Now()
	for id, s := range b.sessions {
		if s.oneOff {
			continue
		}
		c, cc := b.where(s.ip)
		last := s.start
		if n := len(s.times); n > 0 {
			last = s.times[n-1]
		}
		ls := LiveSession{ID: id, IP: s.ip, Country: c, CC: cc, Client: b.clientOf(s.ip, s.client),
			Start: s.start.UTC().Format(time.RFC3339), Last: last.UTC().Format(time.RFC3339), Cmds: lastN(s.cmds, liveCmds),
			Intents: intentsOfCmds(s.cmds), Proto: s.proto,
			Idle: now.Sub(last) > liveIdleMark, Human: s.boss || len(s.humanWhy) > 0, HumanWhy: s.humanWhy,
			Ban: b.liveBan(s.ip), At: s.at}
		if len(s.cmds) > len(ls.Cmds) {
			ls.Total = len(s.cmds)
		}
		out = append(out, ls)
	}
	for ip, d := range b.direct {
		if len(d.cmds) == 0 {
			continue
		}
		c, cc := b.where(ip)
		ls := LiveSession{ID: "oneoff-" + ip, IP: ip, Country: c, CC: cc, Client: b.clientOf(ip, d.client),
			Start: d.first.UTC().Format(time.RFC3339), Last: d.last.UTC().Format(time.RFC3339), Cmds: lastN(d.cmds, liveCmds), OneOff: true, Intents: intentsOfCmds(d.cmds), Ban: b.liveBan(ip)}
		if d.n > len(ls.Cmds) {
			ls.Total = d.n
		}
		out = append(out, ls)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// sendLive pushes the live sessions to the private dashboard at once, and their public
// view at most once per pubLiveEvery: a burst of commands ends with one more update a
// little later, carrying the state at that moment. Call with b.mu held.
func (b *brain) sendLive() {
	fanout(b.clients, "live", b.liveView())
	if len(b.publicClients) == 0 {
		return
	}
	if wait := b.pubLiveEvery - time.Since(b.pubLiveAt); wait > 0 {
		if !b.pubLivePending {
			b.pubLivePending = true
			time.AfterFunc(wait, func() {
				b.mu.Lock()
				defer b.mu.Unlock()
				b.pubLivePending = false
				b.pubLiveAt = time.Now()
				fanout(b.publicClients, "live", b.publicLiveView())
			})
		}
		return
	}
	b.pubLiveAt = time.Now()
	fanout(b.publicClients, "live", b.publicLiveView())
}

// finish records a finished session as the one the replay shows. Call with b.mu held.
func (b *brain) finish(ip, client string, start, end time.Time, cmds []Cmd, oneOff bool) {
	c, cc := b.where(ip)
	r := lastN(cmds, 12)
	b.S.Replay, b.S.ReplayIP = r, ip
	b.S.ReplayInfo = &ReplayInfo{IP: ip, Country: c, CC: cc, Client: b.clientOf(ip, client),
		Start: start.UTC().Format(time.RFC3339), End: end.UTC().Format(time.RFC3339), Cmds: len(cmds), OneOff: oneOff, Intents: intentsOfCmds(cmds)}
	b.broadcast("replay", map[string]any{"replay": r, "ip": ip, "info": b.replayInfoView(false)},
		map[string]any{"replay": publicCmds(r), "ip": maskIP(ip), "info": b.replayInfoView(true)})
}

// liveTick closes the one-off groups that went quiet: they become the last session.
// The per-IP count for bans is kept. Call with b.mu held.
func (b *brain) liveTick(now time.Time) {
	changed := false
	for ip, d := range b.direct {
		if len(d.cmds) > 0 && now.Sub(d.last) > liveQuiet {
			b.finish(ip, d.client, d.first, d.last, d.cmds, true)
			d.cmds = nil
			changed = true
		}
	}
	if changed {
		b.sendLive()
	}
}
