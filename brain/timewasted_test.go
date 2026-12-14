package main

import (
	"testing"
	"time"
)

func TestShellSessionTimeCountsAsTimeWasted(t *testing.T) {
	b := testBrain(t)
	tarpit, week := b.S.Seconds, b.wk.Seconds
	b.onShell(shellLine("Start", ""))
	b.mu.Lock()
	b.sessions["s1"].start = time.Now().Add(-90 * time.Second)
	b.mu.Unlock()
	b.onShell(shellLine("End", ""))
	if d := b.S.Seconds - tarpit; d < 89 || d > 92 {
		t.Fatalf("a 90 s shell session added %.1f s to time wasted", d)
	}
	if d := b.wk.Seconds - week; d < 89 || d > 92 {
		t.Fatalf("the weekly report's time wasted grew by %.1f s, want 90", d)
	}
}
