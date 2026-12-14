package main

import (
	"testing"
	"time"
)

func TestTimelapseStartsAtFirstEvent(t *testing.T) {
	b := testBrain(t)
	now := float64(time.Now().Unix())
	b.tl = []tlPoint{{now - 3600, 1, 2, 1}, {now - 60, 1, 2, 2}}
	if from := b.tlView()["from"].(int64); from != int64(now)-3600 {
		t.Fatalf("from = %d, want the first event %d", from, int64(now)-3600)
	}
	b.tl = nil
	if from := b.tlView()["from"].(int64); from < int64(now)-7*86400-1 || from > int64(now)-7*86400+1 {
		t.Fatalf("empty: from = %d, want 7 days ago", from)
	}
}
