package main

import (
	"strings"
	"testing"
	"time"
)

// Research scanners are named by their network's abuse mailbox or owner.
func TestResearchNet(t *testing.T) {
	yes := []*NetInfo{
		{Name: "SSF-NET", Org: "The Shadowserver Foundation, Inc.", Abuse: "abuse@shadowserver.org"},
		{Name: "CENSY", Org: "Censys, Inc.", Abuse: "abuse@censys.com"},
		{Name: "NL-MODAT", Abuse: "abuse@modat.io"},
		{Name: "FR-ONYPHE", Abuse: "abuse@onyphe.io"},
		{Name: "ICG-ZEN", Abuse: "abuse@internet-census.org"},
		{Name: "NET-X", Abuse: "abuse@abuseradar.com"},
		{Abuse: "abuse@netutils.io"},
		{Name: "INFRAWATCH", Abuse: "abuse@infrawat.ch"},
	}
	for _, n := range yes {
		if researchNet(n) == "" {
			t.Errorf("%+v not recognised as a research scanner", n)
		}
	}
	no := []*NetInfo{nil, {}, {Name: "DIGITALOCEAN", Abuse: "abuse@digitalocean.com"}, {Abuse: "abuse@notcensys.com.example"}}
	for _, n := range no {
		if s := researchNet(n); s != "" {
			t.Errorf("%+v wrongly named %q", n, s)
		}
	}
}

// A research scanner is neither banned nor counted as a ban.
func TestResearchScannerNotBanned(t *testing.T) {
	f := newFakeLAPI(t)
	b := banBrain(t, f)
	b.verifyDelay = time.Hour
	b.netLookup = func(ip string) *NetInfo {
		if ip == "198.51.100.40" {
			return &NetInfo{Name: "SSF-NET", Abuse: "abuse@shadowserver.org"}
		}
		return nil
	}
	b.banTrap("198.51.100.40", "took a bait file", "es")
	f.mu.Lock()
	n := len(f.alerts)
	f.mu.Unlock()
	if n != 0 || b.pushed["198.51.100.40"] || b.wk.Bans != 0 {
		t.Fatalf("research scanner banned: alerts %d pushed %v bans %d", n, b.pushed["198.51.100.40"], b.wk.Bans)
	}
	b.banTrap("198.51.100.41", "took a bait file", "es")
	if !b.pushed["198.51.100.41"] || b.wk.Bans != 1 {
		t.Fatal("an ordinary attacker was not banned")
	}
}

// With no week before it, the report says so instead of printing zeros.
func TestRenderFirstWeekNoPrevious(t *testing.T) {
	w := newWeek(mustTime("2026-12-09T10:00:00Z"))
	w.Conns = 42
	w.hit("es", "198.51.100.1", 0)
	md := renderReport(w, nil, Seen{}, nil, testMeta)
	sum := section(md, "Summary")
	if !strings.Contains(sum, "| Tarpit connections | 42 | — | — |") {
		t.Fatalf("previous column not blank:\n%s", sum)
	}
	if !strings.Contains(sum, "first week") {
		t.Fatalf("no first-week note:\n%s", sum)
	}
}

// Shell time is held by the fake SSH or Telnet, not only counted in the total.
func TestShellTimeGoesToItsDecoy(t *testing.T) {
	b := testBrain(t)
	b.mu.Lock()
	b.sessions["s1"] = &session{ip: "198.51.100.9", start: time.Now().Add(-90 * time.Second), proto: "ssh"}
	b.endSession("s1", "end")
	b.mu.Unlock()
	tw := b.wk.Traps["ssh"]
	if tw == nil || tw.Seconds < 89 {
		t.Fatalf("ssh time held: %+v", tw)
	}
	b.wk.hit("es", "198.51.100.9", 0)
	dec := section(renderReport(b.wk, nil, Seen{}, nil, testMeta), "Decoys")
	for _, l := range strings.Split(dec, "\n") {
		if strings.HasPrefix(l, "| `es`") && !strings.Contains(l, "| — |") {
			t.Fatalf("a decoy that measures no time shows a time: %q", l)
		}
	}
}

// HTTP and SOAP text sent to a login prompt is not a credential pair.
func TestLoginDropsProtocolNoise(t *testing.T) {
	w := newWeek(time.Now())
	w.login(`oap.org/soap/envelope/"`, `xmlns:xsd="http://www.w3.org/2001/XMLSchema"`)
	w.login("GET / HTTP/1.1", "")
	w.login("ab\tc", "x")
	w.login("admin", "admin123")
	if w.LoginTries != 1 || len(w.Logins) != 1 || w.Logins["admin / admin123"] != 1 {
		t.Fatalf("tries %d logins %v", w.LoginTries, w.Logins)
	}
}

// The research check before a ban uses the cache and never waits on the network
// when the lookup is off.
func TestNetForBanUsesCache(t *testing.T) {
	b := testBrain(t)
	b.S.Nets = map[string]*NetInfo{"x": {Start: "185.220.100.0", End: "185.220.103.255", Abuse: "abuse@censys.com", At: time.Now().UTC().Format(time.RFC3339)}}
	if n := b.netForBan("185.220.101.4"); researchNet(n) != "censys.com" {
		t.Fatalf("cache not used: %+v", n)
	}
	start := time.Now()
	if n := b.netForBan("185.220.104.4"); n != nil || time.Since(start) > time.Second {
		t.Fatalf("looked up the network with the lookup off: %+v", n)
	}
}
