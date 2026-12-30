package main

// The shadow: a second brain with the same rules, a folder of its own that goes away with
// the run, and no keys. It gets what the linked addresses do, so the real one never sees
// it. When it would ban, it only says so.

import (
	"encoding/json"
	"log"
	"os"
	"strings"
	"time"
)

const (
	brkCmdMax  = 300
	brkWordFor = 2 * time.Minute
	brkWordLen = 8 // what Icebreaker adds to the nonce
)

// brkBan is a ban held back: a bot would have been out here.
type brkBan struct {
	Trap   string    `json:"trap"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// lineInfo is what decides where a log line goes.
type lineInfo struct {
	ip, id, proto, status, user, cmd string
	took                             time.Duration // on lines written when a visit ends
}

func lineOf(source, line string) (l lineInfo) {
	switch source {
	case "tarpit":
		m := reAccept.FindStringSubmatch(line)
		if m == nil {
			if m = reClose.FindStringSubmatch(line); m != nil {
				l.took, _ = time.ParseDuration(m[2] + "s")
			}
		}
		if m != nil {
			l.ip = m[1]
		}
	case "shell":
		var j struct {
			Event struct{ Protocol, SourceIp, Status, ID, User, Command string } `json:"event"`
		}
		if json.Unmarshal([]byte(line), &j) == nil {
			e := j.Event
			l = lineInfo{ip: e.SourceIp, id: e.ID, proto: e.Protocol, status: e.Status, user: e.User, cmd: e.Command}
		}
	case "lures":
		var j struct{ IP string }
		if json.Unmarshal([]byte(line), &j) == nil {
			l.ip = j.IP
		}
	case "galah":
		var j galahLine
		if json.Unmarshal([]byte(line), &j) == nil {
			l.ip = j.SrcIP
		}
	case "gopot":
		var j gopotLine
		if json.Unmarshal([]byte(line), &j) == nil {
			l.ip = j.from()
			l.took, _ = time.ParseDuration(j.Duration)
		}
	}
	l.ip = brkIP(l.ip)
	return l
}

// readers are the functions that take the lines of each log.
func (b *brain) readers() map[string]func(string) {
	on := func(source string, see func(*brain, string)) func(string) {
		mine := func(line string) { see(b, line) }
		if source != "tarpit" {
			mine = b.threadIn(source, mine)
		}
		return func(line string) {
			if s, test := b.brkTake(source, line, time.Now()); !test {
				mine(line)
			} else if s != nil {
				see(s, line)
			}
		}
	}
	return map[string]func(string){
		"tarpit": on("tarpit", (*brain).onTarpit), "shell": on("shell", (*brain).onShell),
		"lures": on("lures", (*brain).onLure), "galah": on("galah", (*brain).onGalah), "gopot": on("gopot", (*brain).onGoPot),
	}
}

// brkTake says whether a line belongs to the test, and which brain gets it: none for the
// handshake.
func (b *brain) brkTake(source, line string, now time.Time) (shadow *brain, test bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	on := b.brk.TokenHash != "" && now.Before(b.brk.Tail)
	if !on && len(b.brk.Past) == 0 {
		return nil, false
	}
	l := lineOf(source, line)
	if l.took > 0 && !b.brkLinked(l.ip, now) && b.brkWasTest(l.ip, now.Add(-l.took)) {
		return nil, true // a long visit of the test that ends only now
	}
	if !on {
		return nil, false
	}
	if b.brkWord(l, now) {
		return nil, true
	}
	mine := b.brkLinked(l.ip, now)
	if source == "shell" && l.id != "" {
		switch {
		case l.ip == "": // the end of a session does not always say whose it was
			mine = b.brkSess[l.id]
		case mine && l.status == "Start":
			if b.brkSess == nil {
				b.brkSess = map[string]bool{}
			}
			b.brkSess[l.id] = true
		}
		if l.status == "End" {
			delete(b.brkSess, l.id)
		}
	}
	if !mine {
		return nil, false
	}
	if l.cmd != "" && l.proto != "MCP" {
		if b.brk.Commands++; b.brk.Commands > brkCmdMax {
			b.brkEnd("commands", now)
		}
	}
	if b.shadow == nil {
		b.shadow = b.brkShadow()
	}
	return b.shadow, true
}

// brkWord takes the handshake: a login on the fake shell whose name starts with the nonce.
// The rest of the name is Icebreaker's own, and it asks for it back: only the server that
// was really reached can know it.
func (b *brain) brkWord(l lineInfo, now time.Time) bool {
	if l.proto != "SSH" || l.status != "Stateless" || b.brk.Nonce == "" || len(l.user) != len(b.brk.Nonce)+brkWordLen ||
		!strings.HasPrefix(l.user, b.brk.Nonce) || now.Sub(b.brk.Began) > brkWordFor || !b.brkLink(l.ip, now) {
		return false
	}
	for _, w := range b.brk.Words {
		if w == l.user {
			return true
		}
	}
	if len(b.brk.Words) < 4 {
		b.brk.Words = append(b.brk.Words, l.user)
		b.brkSave()
	}
	return true
}

// brkShadow copies the rules one by one: a key added to the config one day must not end up
// here by itself.
func (b *brain) brkShadow() *brain {
	dir, err := os.MkdirTemp("", "atlas-ice-breaker-")
	if err != nil {
		log.Printf("icebreaker: no folder for the test (%v): what it does is dropped", err)
		return nil
	}
	c := b.cfg
	s := newBrain(config{DataDir: dir, BanDuration: c.BanDuration, BanAfterCmds: c.BanAfterCmds, BanOnSessionEnd: c.BanOnSessionEnd,
		HumanBan: c.HumanBan, SessionIdleMin: c.SessionIdleMin, ShellPort: c.ShellPort, TelnetPort: c.TelnetPort, OutMax: c.OutMax,
		SessionOutMax: c.SessionOutMax, NodeName: c.NodeName, Siem: "off", Ports: c.Ports, Lures: c.Lures, Galah: c.Galah,
		GoPot: c.GoPot, LureBan: c.LureBan})
	s.selfIPs = b.selfIPs
	s.banHook = func(ip, reason, trap string) {
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, x := range b.brkBans {
			if x.Trap == trap {
				return // banned once, a bot does not come back to be banned again
			}
		}
		b.brkBans = append(b.brkBans, brkBan{trap, reason, time.Now()})
		b.brkPush(brkEvent{Trap: trap, Kind: "ban", Text: reason})
	}
	return s
}

// brkClear lets go of the shadow. Call with b.mu held.
func (b *brain) brkClear() {
	if b.shadow != nil {
		os.RemoveAll(b.shadow.cfg.DataDir)
		b.shadow = nil
	}
	b.brkSess = nil
}
