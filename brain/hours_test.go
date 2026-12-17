package main

import (
	"testing"
	"time"
)

// The tile shows one segment per hour of the last day: the counts shift with
// the clock, and an hour without activity stays at zero.
func TestDecoyHours(t *testing.T) {
	b := testBrain(t)
	t0 := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	decoyNow = func() time.Time { return t0 }
	defer func() { decoyNow = time.Now }()
	b.decoy("eth", false, 0, "203.0.113.9", "")
	b.decoy("eth", true, 0, "203.0.113.9", "heist")
	decoyNow = func() time.Time { return t0.Add(3 * time.Hour) }
	b.decoy("eth", false, 0, "203.0.113.9", "")
	h := b.S.Decoys["eth"].hours(t0.Add(3 * time.Hour))
	if len(h) != 24 || h[23] != 1 || h[20] != 2 || h[21] != 0 || h[22] != 0 {
		t.Fatalf("hours %v", h)
	}
	// a day later everything has scrolled out
	if h := b.S.Decoys["eth"].hours(t0.Add(30 * time.Hour)); h[23]+h[20] != 0 {
		t.Fatalf("stale hours %v", h)
	}
	if b.S.Decoys["eth"].LastBig != t0.Format(time.RFC3339) {
		t.Fatalf("lastBig %q", b.S.Decoys["eth"].LastBig)
	}
	v := b.decoysView()["eth"].(*DecoyStat)
	if len(v.Hrs) != 24 {
		t.Fatalf("view hours %v", v.Hrs)
	}
}
