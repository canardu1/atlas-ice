package main

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestRestartBeforeTheLink(t *testing.T) {
	b, now := testBrain(t), time.Now()
	b.brkPair(b.brkNewCode(now), now)
	b = newBrain(b.cfg)
	if !b.brkLink(tester, now) {
		t.Fatal("not linked")
	}
}

func TestRestartBeforeCrowdSecAnswers(t *testing.T) {
	b, now, asked, answer := guardBrain(t)
	b.brkLink(tester, now)
	b.brkTick(now)
	asked()
	b = newBrain(b.cfg)
	b.brkTick(now)
	answer(asked().ID + " ok")
	b.brkTick(now)
	if !b.brkReady() {
		t.Fatal("not ready")
	}
}

// systemd can miss a request written while the helper is still closing.
func TestUnreadRequestIsWrittenAgain(t *testing.T) {
	b, now, asked, _ := guardBrain(t)
	b.brkLink(tester, now)
	b.brkTick(now)
	old := now.Add(-time.Hour)
	os.Chtimes(b.cfg.BreakerFile, old, old)
	b.brkTick(now.Add(4 * time.Second))
	if fi, err := os.Stat(b.cfg.BreakerFile); err != nil || fi.ModTime().Equal(old) {
		t.Fatal("the request was left there")
	}
	asked() // taken: not asked twice
	b.brkTick(now.Add(8 * time.Second))
	if asked().ID != "" {
		t.Fatal("asked again while the helper works")
	}
}

func TestLateGuardIsReleased(t *testing.T) {
	b, now, asked, answer := guardBrain(t)
	b.brkLink(tester, now)
	b.brkTick(now)
	id := asked().ID
	b.brkTick(now.Add(16 * time.Second)) // no answer: the run is over
	answer(id + " ok")                   // it comes after all
	b.brkTick(now.Add(3 * time.Minute))
	if a := asked(); a.Op != "release" || a.IP != tester {
		t.Fatalf("the address stays spared: %+v", a)
	}
}

func TestNewCodeStillReleases(t *testing.T) {
	b, now, asked, answer := guardBrain(t)
	b.brkLink(tester, now)
	b.brkTick(now)
	answer(asked().ID + " ok")
	b.brkTick(now)
	b.brkEnd("done", now)
	b.brkNewCode(now.Add(brkTail)) // before the next tick
	b.brkTick(now.Add(brkTail))
	if a := asked(); a.Op != "release" {
		t.Fatalf("%+v", a)
	}
}

func TestBanInFlightStopsAtTheLink(t *testing.T) {
	b, now := testBrain(t), time.Now()
	in, on, done := make(chan bool), make(chan bool), make(chan bool)
	b.netLookup = func(string) *NetInfo { in <- true; <-on; return nil }
	go func() { b.banTrap(tester, "x", "redis"); done <- true }()
	<-in
	b.mu.Lock()
	b.brkPair(b.brkNewCode(now), now)
	b.brkLink(tester, now)
	b.mu.Unlock()
	on <- true
	<-done
	if len(b.pushed) != 0 || b.wk.Bans != 0 {
		t.Fatal("banned while linked")
	}
}

// The tarpit and go-pot write a line when the visit ends, even hours later.
func TestLongVisitsEndingAfterTheRun(t *testing.T) {
	for source, line := range map[string]string{
		"tarpit": "CLOSE host=%s port=4242 time=3600.0 bytes=100",
		"gopot":  `{"level":"info","msg":"x","src_ip":"%s","method":"GET","path":"/.env","duration":"1h0m0s"}`,
	} {
		b, _ := linkedBrain(t, time.Now().Add(-50*time.Minute))
		b.brkLinked(tester, time.Now())
		b.brk.IPs[tester] = time.Now().Add(-61 * time.Minute)
		b.brkEnd("done", time.Now().Add(-30*time.Minute))
		b.brkTick(time.Now())
		read, before := feeds(b)[source], everything(t, b)
		read(fmt.Sprintf(line, tester))
		if everything(t, b) != before {
			t.Errorf("%s: the end of the test was counted", source)
		}
		if read(fmt.Sprintf(line, stranger)); everything(t, b) == before {
			t.Errorf("%s: a real visitor was lost", source)
		}
	}
}

func TestRestartKeepsWhatThePageShows(t *testing.T) {
	now := time.Now()
	b, _ := linkedBrain(t, now)
	b.cfg.ShellPort = 2223
	b.brkTell([]brkEvent{{Trap: "ssh", Layer: 1, Kind: "ask", Text: "id"}, {Trap: "ssh", Layer: 1, Kind: "held", Text: "x"}})
	b.brkBans = []brkBan{{Trap: "ssh"}}
	b.save()
	c := newBrain(b.cfg)
	if len(c.brkFeed) != 3 || c.brkN != 3 || c.brkAsked != 1 || len(c.brkBans) != 1 || c.brkResults["ssh"][1] != "held" {
		t.Fatalf("%+v %d %d %+v %+v", c.brkFeed, c.brkN, c.brkAsked, c.brkBans, c.brkResults)
	}
}
