package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// selfBrain is a brain whose CrowdSec is a local fake that counts the alerts it gets.
func selfBrain(t *testing.T) (*brain, *atomic.Int32) {
	t.Helper()
	var alerts atomic.Int32
	cs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/alerts") {
			alerts.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`["1"]`))
			return
		}
		_, _ = w.Write([]byte(`{"code":200,"token":"t","expire":"2099-01-01T00:00:00Z"}`))
	}))
	t.Cleanup(cs.Close)
	b := testBrain(t)
	b.cfg.CSURL, b.cfg.CSMachinePW, b.cfg.BanDuration = cs.URL, "x", "24h"
	b.selfIPs = func() []net.IP { return []net.IP{net.ParseIP("203.0.113.80"), net.ParseIP("2001:db8::80")} }
	return b, &alerts
}

// A request made on the server itself, to one of its own traps, once banned
// 127.0.0.1 and cut the brain, CrowdSec and the web server off from each other.
func TestTheServerNeverBansItself(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "127.0.1.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "203.0.113.80", "2001:db8::80"} {
		b, alerts := selfBrain(t)
		b.ban(ip, "took a bait file")
		if n := alerts.Load(); n != 0 || b.pushed[ip] || b.wk.Bans != 0 {
			t.Errorf("%s: the server banned itself (%d alerts, %d bans counted)", ip, n, b.wk.Bans)
		}
		if err := b.manualBan(ip, "", ""); err == nil || !strings.Contains(err.Error(), "this server") {
			t.Errorf("%s: a manual ban must say it is this server, got %v", ip, err)
		}
		if n := alerts.Load(); n != 0 {
			t.Errorf("%s: the manual ban reached CrowdSec", ip)
		}
	}
}

// Everybody else still gets banned, a neighbour on the same network included.
func TestAnAttackerIsStillBanned(t *testing.T) {
	for _, ip := range []string{"198.51.100.7", "203.0.113.81", "10.0.0.9"} {
		b, alerts := selfBrain(t)
		b.research[ip] = false
		b.ban(ip, "took a bait file")
		if n := alerts.Load(); n != 1 || !b.pushed[ip] {
			t.Errorf("%s: want one ban, got %d alerts", ip, n)
		}
	}
}

// The addresses come from the machine's own network cards.
func TestLocalIPsAreRead(t *testing.T) {
	found := false
	for _, ip := range localIPs() {
		found = found || ip.IsLoopback()
	}
	if !found {
		t.Fatal("the loopback address is on every machine")
	}
}
