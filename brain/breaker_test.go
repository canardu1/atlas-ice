package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	tester   = "198.51.100.7" // Icebreaker
	stranger = "203.0.113.9"  // everybody else
)

// linkedBrain has a run on, with the tester's address linked.
func linkedBrain(t *testing.T, now time.Time) (*brain, string) {
	t.Helper()
	b := testBrain(t)
	token, _, ok := b.brkPair(b.brkNewCode(now), now)
	if !ok {
		t.Fatal("the code was refused")
	}
	b.brkLink(tester, now)
	return b, token
}

func TestBreakerCodeWorksOnceAndExpires(t *testing.T) {
	b, now := testBrain(t), time.Now()
	c := b.brkNewCode(now)
	if !regexp.MustCompile(`^[A-HJKMNP-TV-Z2-9]{4}(-[A-HJKMNP-TV-Z2-9]{4}){2}$`).MatchString(c) {
		t.Fatal(c)
	}
	if _, _, ok := b.brkPair(c, now.Add(16*time.Minute)); ok {
		t.Fatal("an expired code was accepted")
	}
	old := c
	c = b.brkNewCode(now)
	if _, _, ok := b.brkPair(old, now); ok {
		t.Fatal("a replaced code was accepted")
	}
	if _, _, ok := b.brkPair(" "+strings.ToLower(strings.ReplaceAll(c, "-", " ")), now); !ok {
		t.Fatal("the code was refused in small letters")
	}
	if _, _, ok := b.brkPair(c, now); ok {
		t.Fatal("the code worked twice")
	}
	if b.brkNewCode(now) != "" {
		t.Fatal("a second code during a run")
	}
}

func TestBreakerWithoutCode(t *testing.T) {
	b, now := testBrain(t), time.Now()
	for _, c := range []string{"", "AAAA-AAAA-AAAA"} {
		if _, _, ok := b.brkPair(c, now); ok {
			t.Fatalf("%q was accepted", c)
		}
	}
	if b.brkLinked(tester, now) || b.brkLinked("", now) {
		t.Fatal("linked without a run")
	}
}

func TestBreakerFileHoldsNoCode(t *testing.T) {
	b, now := testBrain(t), time.Now()
	c := b.brkNewCode(now)
	file := func() string {
		raw, err := os.ReadFile(filepath.Join(b.cfg.DataDir, "breaker.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if s := file(); strings.Contains(s, c) || strings.Contains(s, strings.ReplaceAll(c, "-", "")) {
		t.Fatal("the code is in the file")
	}
	token, _, _ := b.brkPair(c, now)
	if len(token) < 32 || strings.Contains(file(), token) {
		t.Fatal("the token is short, or in the file")
	}
}

func TestBreakerSurvivesRestart(t *testing.T) {
	now := time.Now()
	b, token := linkedBrain(t, now)
	again := newBrain(b.cfg)
	if !again.brkLinked(tester, now.Add(time.Minute)) || !again.brkToken(token, now) {
		t.Fatal("the run was lost with the restart")
	}
}

func TestBreakerTail(t *testing.T) {
	now := time.Now()
	b, _ := linkedBrain(t, now)
	end := now.Add(10 * time.Minute)
	b.brkEnd("done", end)
	b.brkEnd("stopped", end.Add(time.Second)) // the first reason holds
	if !b.brkLinked(tester, end.Add(time.Minute)) || b.brkLinked(tester, end.Add(3*time.Minute)) {
		t.Fatal("the tail is not two minutes")
	}
	if b.brk.Why != "done" || len(b.brk.Past) != 1 || b.brk.Past[0].IP != tester || !b.brk.Past[0].To.Equal(end.Add(brkTail)) {
		t.Fatalf("%q %+v", b.brk.Why, b.brk.Past)
	}
	if b.brkRunning(end) {
		t.Fatal("still running")
	}
	if b.brkNewCode(end.Add(time.Minute)) != "" || b.brkNewCode(end.Add(3*time.Minute)) == "" {
		t.Fatal("a new code must wait for the tail, and no longer")
	}
}

func TestBreakerStopsAfterAnHour(t *testing.T) {
	now := time.Now()
	b, _ := linkedBrain(t, now)
	b.brkTick(now.Add(59 * time.Minute))
	if !b.brkRunning(now.Add(59 * time.Minute)) {
		t.Fatal("stopped early")
	}
	b.brkTick(now.Add(61 * time.Minute))
	if b.brk.Why != "time" || b.brkLinked(tester, now.Add(64*time.Minute)) {
		t.Fatalf("%q", b.brk.Why)
	}
}

func TestBreakerLinksTwoAddressesAtMost(t *testing.T) {
	now := time.Now()
	b, _ := linkedBrain(t, now)
	if !b.brkLink("2001:db8::7", now) || !b.brkLink(tester, now) {
		t.Fatal("IPv4 and IPv6 must both link")
	}
	if b.brkLink(stranger, now) || b.brkLinked(stranger, now) {
		t.Fatal("a third address was linked")
	}
}
