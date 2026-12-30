package main

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestIcebreakerPageIsPrivate(t *testing.T) {
	b, _ := apiBrain(t)
	h := b.routes()
	for _, p := range []string{"/icebreaker", "/icebreaker.html"} {
		if w := do(h, "GET", p, ""); w.Code != 401 {
			t.Errorf("%s without password: %d", p, w.Code)
		}
		if w := do(h, "GET", p, basicPW); w.Code != 200 || !strings.Contains(w.Body.String(), "Generate code") {
			t.Errorf("%s: %d", p, w.Code)
		}
		if w := do(h, "GET", "/public"+p, ""); w.Code != 404 {
			t.Errorf("/public%s: %d", p, w.Code)
		}
	}
}

// What the traps answered is on this page: it goes in as text, never as HTML.
func TestIcebreakerPageWritesTextOnly(t *testing.T) {
	if m := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser`).Find(breakerHTML); m != nil {
		t.Errorf("the page uses %s", m)
	}
}

// The page shows the link and the bans where they happened, among the probes.
func TestFeedHoldsLinkAndBans(t *testing.T) {
	b, _ := linkedBrain(t, time.Now())
	b.cfg.ShellPort = 2223
	b.brkTell([]brkEvent{{Trap: "ssh", Layer: 1, Kind: "ban", Text: "made up"}, {Trap: "ssh", Layer: 1, Kind: "ask", Text: "id"}})
	b.mu.Lock()
	s := b.brkShadow()
	b.mu.Unlock()
	s.banTrap(tester, "a reason", "ssh")
	got := ""
	for _, e := range b.brkFeed {
		got += e.Kind + ":" + e.Text + " "
	}
	if got != "link:IPv4 ask:id ban:a reason " {
		t.Fatal(got)
	}
	if b.brkView(time.Now())["now"].(int64) < 1 {
		t.Fatal("the page counts down on the clock of the server")
	}
}
