package main

import (
	"strings"
	"testing"
)

// A refused guess still counts its tries, and getting in with the bitcoin.conf
// password reads differently from a guess.
func TestBTCLoginTriesAndAccess(t *testing.T) {
	b := testBrain(t)
	ip := "198.51.100.20"
	for _, d := range []string{"rpcuser:rpcpass (try 1, refused)", "admin:admin (try 2, refused)", "bitcoin:bitcoin (try 3, refused)"} {
		b.onLure(`{"t":"2026-12-15T10:00:00Z","trap":"btc","ip":"` + ip + `","action":"login","detail":"` + d + `"}`)
	}
	b.onLure(`{"t":"2026-12-15T10:00:01Z","trap":"btc","ip":"` + ip + `","action":"login","detail":"backup:Bk0ff1ce!Bitco1n (try 4)"}`)
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles[ip]
	if p == nil || !p.Tags["hammer"] {
		t.Fatalf("three refused tries make a hammer: %+v", p)
	}
	var feed []string
	for _, e := range b.S.Feed {
		feed = append(feed, e.Msg)
	}
	all := strings.Join(feed, "\n")
	if !strings.Contains(all, "got into the Bitcoin RPC with the password from bitcoin.conf") {
		t.Fatalf("access not told apart:\n%s", all)
	}
}
