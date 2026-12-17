package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A counted action ("heist" on the fake Ethereum node) is kept with who and what,
// so the dashboard can show what the number counts.
func TestDecoyKeepsCountedActions(t *testing.T) {
	b := testBrain(t)
	b.cfg.LureBan = false
	b.onLure(`{"trap":"eth","ip":"203.0.113.9","action":"connect","detail":""}`)
	b.onLure(`{"trap":"eth","ip":"203.0.113.9","action":"heist","detail":"eth_sendTransaction to 0xdead"}`)
	d := b.S.Decoys["eth"]
	if d == nil || d.Big != 1 || len(d.Recent) != 1 {
		t.Fatalf("decoy %+v", d)
	}
	h := d.Recent[0]
	if h.IP != "203.0.113.9" || !strings.Contains(h.What, "eth_sendTransaction to 0xdead") || h.T == "" {
		t.Fatalf("hit %+v", h)
	}
}

func TestDecoyRecentCapped(t *testing.T) {
	b := testBrain(t)
	for i := 0; i < decoyRecentMax+5; i++ {
		b.decoy("smtp", true, 0, "203.0.113.9", fmt.Sprintf("login %d", i))
	}
	r := b.S.Decoys["smtp"].Recent
	if len(r) != decoyRecentMax || r[len(r)-1].What != fmt.Sprintf("login %d", decoyRecentMax+4) || r[0].What != "login 5" {
		t.Fatalf("len %d first %q last %q", len(r), r[0].What, r[len(r)-1].What)
	}
}

// The tile counters go to the public page too: the details must not.
func TestDecoysViewHidesDetails(t *testing.T) {
	b := testBrain(t)
	b.decoy("eth", true, 0, "203.0.113.9", "heist: secret detail")
	j, _ := json.Marshal(b.decoysView())
	if strings.Contains(string(j), "203.0.113.9") || strings.Contains(string(j), "secret detail") {
		t.Fatalf("view leaks details: %s", j)
	}
	if !strings.Contains(string(j), `"big":1`) {
		t.Fatalf("view lost the counter: %s", j)
	}
}

func TestDecoyAPI(t *testing.T) {
	b, h := routeBrain(t, "tok")
	b.mu.Lock()
	b.decoy("eth", true, 0, "203.0.113.9", "heist: first")
	b.decoy("eth", true, 0, "203.0.113.10", "heist: second")
	b.mu.Unlock()
	if w := do(h, "GET", "/api/decoy?id=eth", ""); w.Code != 401 {
		t.Fatalf("no password: %d", w.Code)
	}
	if w := do(h, "GET", "/api/decoy?id=eth", "Bearer tok"); w.Code != 401 {
		t.Fatalf("report token: %d", w.Code)
	}
	w := do(h, "GET", "/api/decoy?id=eth", basicPW)
	var out struct {
		ID     string     `json:"id"`
		Big    int        `json:"big"`
		Recent []DecoyHit `json:"recent"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if out.ID != "eth" || out.Big != 2 || len(out.Recent) != 2 || out.Recent[0].What != "heist: second" {
		t.Fatalf("newest first expected: %+v", out)
	}
	if w := do(h, "GET", "/api/decoy?id=nope", basicPW); w.Code != 200 || !strings.Contains(w.Body.String(), `"recent":[]`) {
		t.Fatalf("unknown decoy: %d %s", w.Code, w.Body)
	}
}
