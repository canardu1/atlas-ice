package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type guardAsk struct{ Op, IP, ID string }

func guardBrain(t *testing.T) (b *brain, now time.Time, asked func() guardAsk, answer func(string)) {
	t.Helper()
	dir := t.TempDir()
	b = newBrain(config{DataDir: dir, CSMachinePW: "x", BreakerFile: filepath.Join(dir, "ask.json"), BreakerAck: filepath.Join(dir, "ack")})
	now = time.Now()
	b.brkPair(b.brkNewCode(now), now)
	asked = func() (a guardAsk) {
		raw, _ := os.ReadFile(b.cfg.BreakerFile)
		json.Unmarshal(raw, &a)
		os.Remove(b.cfg.BreakerFile)
		return a
	}
	answer = func(s string) { os.WriteFile(b.cfg.BreakerAck, []byte(s+"\n"), 0o600) }
	return
}

func TestLinkWaitsForCrowdSec(t *testing.T) {
	b, now, asked, answer := guardBrain(t)
	if b.brkReady() {
		t.Fatal("ready before the link")
	}
	b.brkLink(tester, now)
	b.brkLink("2001:db8::7", now)
	b.brkTick(now)
	a := asked()
	if a.Op != "guard" || a.IP == "" || a.ID == "" || b.brkReady() {
		t.Fatalf("%+v", a)
	}
	answer("another ok")
	b.brkTick(now)
	if b.brkReady() || asked().ID != "" {
		t.Fatal("one question at a time, and only its own answer counts")
	}
	answer(a.ID + " ok")
	b.brkTick(now)
	c := asked()
	if c.IP == a.IP || c.Op != "guard" || b.brkReady() {
		t.Fatalf("the second address: %+v", c)
	}
	answer(c.ID + " ok")
	b.brkTick(now)
	if !b.brkReady() {
		t.Fatal("not ready with both guarded")
	}
	b.brkEnd("done", now)
	b.brkTick(now.Add(time.Minute))
	if asked().Op != "" {
		t.Fatal("released while its last lines may still come")
	}
	b.brkTick(now.Add(3 * time.Minute))
	a = asked()
	answer(a.ID + " ok")
	b.brkTick(now.Add(3 * time.Minute))
	if c = asked(); a.Op != "release" || c.Op != "release" || a.IP == c.IP {
		t.Fatalf("%+v %+v", a, c)
	}
	answer(c.ID + " failed") // it runs out by itself anyway
	b.brkTick(now.Add(3 * time.Minute))
	b.brkTick(now.Add(3 * time.Minute))
	if asked().Op != "" {
		t.Fatal("asked again")
	}
}

func TestLinkRefusedWhenGuardFails(t *testing.T) {
	for _, silent := range []bool{false, true} {
		b, now, asked, answer := guardBrain(t)
		b.brkLink(tester, now)
		b.brkTick(now)
		if a := asked(); !silent {
			answer(a.ID + " failed")
		}
		b.brkTick(now.Add(16 * time.Second))
		if b.brk.Why != "crowdsec" || b.brkReady() || b.brkRunning(now) {
			t.Fatalf("silent %v: %q", silent, b.brk.Why)
		}
	}
}

func TestNoCrowdSecNothingToAsk(t *testing.T) {
	b, _ := linkedBrain(t, time.Now())
	if !b.brkReady() {
		t.Fatal("there is nobody to wait for")
	}
}
