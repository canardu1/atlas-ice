package main

import (
	"strings"
	"testing"
)

// The fake mail refuses some passwords before one gets in: the tries still
// count, and getting in reads differently from a guess.
func TestMailLoginRefusedAndAccess(t *testing.T) {
	b := testBrain(t)
	ip := "198.51.100.21"
	line := func(action, detail string) {
		b.onLure(`{"t":"2026-12-15T10:00:00Z","trap":"imap","ip":"` + ip + `","action":"` + action + `","detail":"` + detail + `"}`)
	}
	line("login", "backup / one (try 1, refused)")
	line("login", "backup / two (try 2, refused)")
	line("login", "backup / three (try 3)")
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles[ip]
	if p == nil || !p.Tags["hammer"] || p.Logins != 3 {
		t.Fatalf("three tries make a hammer: %+v", p)
	}
	var feed []string
	for _, e := range b.S.Feed {
		feed = append(feed, e.Msg)
	}
	all := strings.Join(feed, "\n")
	if !strings.Contains(all, "IMAP credentials backup / one · refused") || !strings.Contains(all, "got into the fake mailbox (IMAP) with backup / three") {
		t.Fatalf("feed:\n%s", all)
	}
	if b.wk.Passwords["one"] != 1 || b.wk.Passwords["three"] != 1 {
		t.Fatalf("refused passwords belong in the report too: %v", b.wk.Passwords)
	}
}

// The first bytes of a connection go to the weekly report, and count neither
// as a second visit nor as an event of the feed.
func TestFirstBytesGoToTheReport(t *testing.T) {
	b := testBrain(t)
	b.onLure(`{"t":"2026-12-15T10:00:00Z","trap":"pop3","ip":"198.51.100.22","action":"connect","detail":""}`)
	hits, feed := b.wk.Traps["pop3"].Hits, len(b.S.Feed)
	b.onLure(`{"t":"2026-12-15T10:00:01Z","trap":"pop3","ip":"198.51.100.22","action":"first","detail":"TLS hello"}`)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wk.Traps["pop3"].Hits != hits || len(b.S.Feed) != feed {
		t.Fatalf("a second visit was counted: %d hits, %d events", b.wk.Traps["pop3"].Hits, len(b.S.Feed))
	}
	r := renderReport(b.wk, nil, Seen{}, nil, testMeta)
	if !strings.Contains(r, "First bytes sent to ADB, POP3 and IMAP") || !strings.Contains(r, "pop3 · TLS hello") {
		t.Fatal("not in the report")
	}
}
