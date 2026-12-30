package main

// CrowdSec reads some logs by itself and could ban the test without asking the brain. Before
// a run starts, a root helper (scripts/breaker.sh) puts the address on a CrowdSec list that
// runs out by itself. No answer, no run.

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"
)

const brkAskFor = 15 * time.Second

type brkAsk struct {
	op, ip, id string
	at, sent   time.Time
}

// brkReady says whether the run may begin: linked, and nothing left that could ban it. Call
// with b.mu held.
func (b *brain) brkReady() bool {
	if b.brk.Why != "" || len(b.brk.IPs) == 0 {
		return false
	}
	for ip := range b.brk.IPs {
		if b.cfg.CSMachinePW != "" && !b.brk.Guard[ip] {
			return false
		}
	}
	return true
}

// brkGuards asks one thing at a time, every second. Call with b.mu held.
func (b *brain) brkGuards(now time.Time) {
	if b.cfg.CSMachinePW == "" {
		return
	}
	if a := b.brkAsk; a != nil {
		raw, _ := os.ReadFile(b.cfg.BreakerAck)
		id, answer, _ := strings.Cut(strings.TrimSpace(string(raw)), " ")
		if id != a.id {
			if now.Sub(a.at) < brkAskFor {
				if _, err := os.Stat(b.cfg.BreakerFile); err == nil && now.Sub(a.sent) >= 3*time.Second {
					b.brkWrite(now) // nobody took it: systemd may have missed it
				}
				return
			}
			answer = "no answer"
		}
		b.brkAsk = nil
		if _, still := b.brk.IPs[a.ip]; still && a.op == "guard" {
			if answer == "ok" {
				b.brk.Guard[a.ip] = true
			} else {
				b.brk.Guard[a.ip] = true // it may still happen: take it back at the end
				b.brkEnd("crowdsec", now)
			}
			b.brkSave()
		}
	}
	if !now.Before(b.brk.Tail) && len(b.brk.IPs) > 0 {
		b.brkLetGo()
		b.brkSave()
	}
	if b.brkRunning(now) {
		for ip := range b.brk.IPs {
			if !b.brk.Guard[ip] {
				b.brkSend("guard", ip, now)
				return
			}
		}
	}
	if len(b.brk.Release) > 0 {
		ip := b.brk.Release[0]
		b.brk.Release = slices.Clone(b.brk.Release[1:])
		if _, again := b.brk.IPs[ip]; !again { // a new run may have linked it meanwhile
			b.brkSend("release", ip, now)
		}
		b.brkSave()
	}
}

// brkLetGo unlinks the addresses of a run that is over.
func (b *brain) brkLetGo() {
	for ip := range b.brk.Guard {
		b.brk.Release = append(b.brk.Release, ip)
	}
	b.brk.IPs, b.brk.Guard = map[string]time.Time{}, map[string]bool{}
}

func (b *brain) brkSend(op, ip string, now time.Time) {
	b.brkAsk = &brkAsk{op: op, ip: ip, id: brkRandom(12), at: now}
	b.brkWrite(now)
}

func (b *brain) brkWrite(now time.Time) {
	a := b.brkAsk
	a.sent = now
	j, _ := json.Marshal(map[string]string{"op": a.op, "ip": a.ip, "id": a.id})
	tmp := b.cfg.BreakerFile + ".tmp"
	if os.WriteFile(tmp, j, 0o644) == nil {
		_ = os.Rename(tmp, b.cfg.BreakerFile)
	}
}
