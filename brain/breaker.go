package main

// Icebreaker: a program that attacks this ICE from another computer, for its owner, and
// tells which traps give themselves away. A one-time code from the dashboard starts a run.
// While it is on, what comes from the linked addresses never reaches the real numbers and
// never leads to a ban (breakershadow.go). The traps know nothing about it.

import (
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	brkAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789" // nothing that looks like something else
	brkCodeFor  = 15 * time.Minute
	brkRunFor   = time.Hour
	brkTail     = 2 * time.Minute  // log lines still to come when a run ends
	brkTokenFor = 10 * time.Minute // after the tail: the report comes last
	brkPastMax  = 400
	brkIPsMax   = 2 // one IPv4 and one IPv6
)

// breaker is the run, and the ones before it. The exported fields are in breaker.json: a
// restart must not turn the tester into an attacker.
type breaker struct {
	CodeHash  string               `json:"codeHash,omitempty"`
	CodeUntil time.Time            `json:"codeUntil"`
	TokenHash string               `json:"tokenHash,omitempty"`
	Nonce     string               `json:"nonce,omitempty"`
	Began     time.Time            `json:"began"`
	Until     time.Time            `json:"until"`
	Tail      time.Time            `json:"tail"` // the addresses stay linked until then
	Why       string               `json:"why,omitempty"`
	Words     []string             `json:"words,omitempty"` // the handshake, as it arrived
	Commands  int                  `json:"commands"`
	IPs       map[string]time.Time `json:"ips,omitempty"`
	Guard     map[string]bool      `json:"guard,omitempty"`   // CrowdSec will not ban these
	Release   []string             `json:"release,omitempty"` // to take off its list
	Past      []breakerPast        `json:"past,omitempty"`
}

type breakerPast struct {
	IP   string    `json:"ip"`
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

func (b *brain) brkFile() string { return filepath.Join(b.cfg.DataDir, "breaker.json") }

func (b *brain) brkSave() { writeJSON(b.brkFile(), b.brk) }

func brkHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func brkSame(s, hash string) bool {
	return hash != "" && subtle.ConstantTimeCompare([]byte(brkHash(s)), []byte(hash)) == 1
}

func brkRandom(n int) string {
	out := make([]byte, 0, n)
	for buf := make([]byte, 32); len(out) < n; {
		if _, err := crand.Read(buf); err != nil {
			panic(err)
		}
		for _, c := range buf {
			// 240 is 8 times the alphabet: every letter is as likely as the others
			if c < 240 && len(out) < n {
				out = append(out, brkAlphabet[int(c)%len(brkAlphabet)])
			}
		}
	}
	return string(out)
}

// All the functions below must be called with b.mu held.

// brkLive is what the page shows of a run. It is saved less often than the link: a crash
// may cost the last lines, never the link.
type brkLive struct {
	Began    time.Time
	Bans     []brkBan
	Feed     []brkEvent
	Results  map[string]map[int]string
	N, Asked int
}

func (b *brain) brkLiveFile() string { return filepath.Join(b.cfg.DataDir, "breaker-live.json") }

func (b *brain) brkLiveSave() {
	if b.brk.TokenHash != "" {
		writeJSON(b.brkLiveFile(), brkLive{b.brk.Began, b.brkBans, b.brkFeed, b.brkResults, b.brkN, b.brkAsked})
	}
}

func (b *brain) brkLoad() {
	readJSON(b.brkFile(), &b.brk)
	if b.brk.IPs == nil {
		b.brk.IPs = map[string]time.Time{}
	}
	if b.brk.Guard == nil {
		b.brk.Guard = map[string]bool{}
	}
	var l brkLive
	readJSON(b.brkLiveFile(), &l)
	if b.brk.TokenHash != "" && l.Began.Equal(b.brk.Began) {
		b.brkBans, b.brkFeed, b.brkResults, b.brkN, b.brkAsked = l.Bans, l.Feed, l.Results, l.N, l.Asked
	}
}

// brkNewCode makes a code and forgets the one still waiting. "" while a run is on.
func (b *brain) brkNewCode(now time.Time) string {
	if now.Before(b.brk.Tail) {
		return ""
	}
	b.brkLetGo()
	c := brkRandom(12)
	b.brk = breaker{CodeHash: brkHash(c), CodeUntil: now.Add(brkCodeFor), Release: b.brk.Release, Past: b.brk.Past}
	b.brkSave()
	return c[:4] + "-" + c[4:8] + "-" + c[8:]
}

// brkPair takes the code and starts the run. The nonce opens the word Icebreaker types on
// the fake shell, to show that this is the server it reaches.
func (b *brain) brkPair(code string, now time.Time) (token, nonce string, ok bool) {
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	if !brkSame(code, b.brk.CodeHash) || !now.Before(b.brk.CodeUntil) {
		return "", "", false
	}
	b.brkClear()
	b.brkBans, b.brkFeed, b.brkResults, b.brkN, b.brkAsked = nil, nil, nil, 0, 0
	token, nonce = brkRandom(40), "ib"+strings.ToLower(brkRandom(8))
	b.brk = breaker{TokenHash: brkHash(token), Nonce: nonce, Began: now, Until: now.Add(brkRunFor),
		Tail: now.Add(brkRunFor + brkTail), IPs: map[string]time.Time{}, Guard: map[string]bool{},
		Release: b.brk.Release, Past: b.brk.Past}
	b.brkSave()
	return token, nonce, true
}

func (b *brain) brkRunning(now time.Time) bool {
	return b.brk.TokenHash != "" && b.brk.Why == "" && now.Before(b.brk.Until)
}

// brkToken knows the token of the last run, a little longer than the run.
func (b *brain) brkToken(token string, now time.Time) bool {
	return brkSame(token, b.brk.TokenHash) && now.Before(b.brk.Tail.Add(brkTokenFor))
}

func brkIP(ip string) string {
	if p := net.ParseIP(clean(ip)); p != nil {
		return p.String()
	}
	return ""
}

func (b *brain) brkLink(ip string, now time.Time) bool {
	if ip = brkIP(ip); ip == "" || !b.brkRunning(now) {
		return false
	}
	if _, ok := b.brk.IPs[ip]; ok {
		return true
	}
	if len(b.brk.IPs) >= brkIPsMax {
		return false
	}
	b.brk.IPs[ip] = now
	b.brkPush(brkEvent{Kind: "link", Text: brkFamily(ip)})
	// what it had open before: its end goes to the shadow, here it would never close
	delete(b.open, ip)
	for id, s := range b.sessions {
		if s.ip == ip {
			delete(b.sessions, id)
		}
	}
	b.brkSave()
	return true
}

func (b *brain) brkLinked(ip string, now time.Time) bool {
	if len(b.brk.IPs) == 0 || !now.Before(b.brk.Tail) {
		return false
	}
	_, ok := b.brk.IPs[brkIP(ip)]
	return ok
}

// brkEnd closes the run: "done", "stopped", "time", "commands" or "crowdsec". The addresses stay linked
// for the tail, or the last lines of the test would count as an attack.
func (b *brain) brkEnd(why string, now time.Time) {
	if b.brk.TokenHash == "" || b.brk.Why != "" {
		return
	}
	b.brk.Why, b.brk.Tail = why, now.Add(brkTail)
	b.brkLiveSave()
	for ip, from := range b.brk.IPs {
		b.brk.Past = append(b.brk.Past, breakerPast{ip, from, b.brk.Tail})
	}
	if n := len(b.brk.Past) - brkPastMax; n > 0 {
		b.brk.Past = append([]breakerPast(nil), b.brk.Past[n:]...)
	}
	b.brkSave()
}

func (b *brain) brkTick(now time.Time) {
	if b.brk.TokenHash != "" && !now.Before(b.brk.Until) {
		b.brkEnd("time", now)
	}
	if !now.Before(b.brk.Tail) {
		b.brkClear()
	}
	b.brkGuards(now)
}

// brkWasTest says whether what an address did then was part of a run, for whoever reads the
// old logs. They keep whole seconds: hence the one second before.
func (b *brain) brkWasTest(ip string, at time.Time) bool {
	ip = brkIP(ip)
	in := func(from, to time.Time) bool { return !at.Before(from.Add(-time.Second)) && at.Before(to) }
	if from, ok := b.brk.IPs[ip]; ok && in(from, b.brk.Tail) {
		return true
	}
	for _, p := range b.brk.Past {
		if p.IP == ip && in(p.From, p.To) {
			return true
		}
	}
	return false
}

// brkTester says whether a run ever came from this address.
func (b *brain) brkTester(ip string) bool {
	ip = brkIP(ip)
	_, on := b.brk.IPs[ip]
	return on || slices.ContainsFunc(b.brk.Past, func(p breakerPast) bool { return p.IP == ip })
}
