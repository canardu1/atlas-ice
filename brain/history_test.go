package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func histEv(t, ip, msg string, stage int) Event {
	return Event{T: t, IP: ip, Msg: msg, Stage: stage, CC: "US", Country: "United States"}
}

func ips(evs []Event) string {
	s := ""
	for _, e := range evs {
		s += e.IP + " "
	}
	return s
}

func TestHistoryPagesNewestFirstAcrossDays(t *testing.T) {
	h := newHistory(t.TempDir())
	h.add(histEv("2026-12-13T10:00:00Z", "1.0.0.1", "trapped in the fake SSH banner", 1))
	h.add(histEv("2026-12-13T11:00:00Z", "1.0.0.2", "$ uname -a", 2))
	h.add(histEv("2026-12-14T09:00:00Z", "1.0.0.3", "banned on every port", 3))
	h.add(histEv("2026-12-14T09:05:00Z", "1.0.0.4", "$ cat /etc/shadow", 2))

	p1 := h.query(historyQuery{Limit: 3})
	if ips(p1.Events) != "1.0.0.4 1.0.0.3 1.0.0.2 " || p1.Next == "" {
		t.Fatalf("page 1: %s next=%q", ips(p1.Events), p1.Next)
	}
	p2 := h.query(historyQuery{Limit: 3, Cursor: p1.Next})
	if ips(p2.Events) != "1.0.0.1 " || p2.Next != "" {
		t.Fatalf("page 2: %s next=%q", ips(p2.Events), p2.Next)
	}
	if got := h.query(historyQuery{Limit: 10, Q: "SHADOW"}); ips(got.Events) != "1.0.0.4 " {
		t.Fatalf("search ignores case: %s", ips(got.Events))
	}
	if got := h.query(historyQuery{Limit: 10, Q: "1.0.0.2"}); ips(got.Events) != "1.0.0.2 " {
		t.Fatalf("search by IP: %s", ips(got.Events))
	}
	if got := h.query(historyQuery{Limit: 10, Stage: 2}); ips(got.Events) != "1.0.0.4 1.0.0.2 " {
		t.Fatalf("stage filter: %s", ips(got.Events))
	}
	if got := h.query(historyQuery{Limit: 10, Day: "2026-12-13"}); ips(got.Events) != "1.0.0.2 1.0.0.1 " {
		t.Fatalf("day filter: %s", ips(got.Events))
	}
	if d := h.query(historyQuery{Limit: 1}).Days; len(d) != 2 || d[0] != "2026-12-14" {
		t.Fatalf("days, newest first: %v", d)
	}
	if got := h.query(historyQuery{Limit: 10, Cursor: "../../etc/passwd:5"}); len(got.Events) != 0 {
		t.Fatalf("a bad cursor reads nothing: %v", got.Events)
	}
}

func TestHistoryPruneKeeps90Days(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"2026-09-14.jsonl", "2026-09-16.jsonl", "2026-12-14.jsonl", "notes.txt"} {
		os.WriteFile(filepath.Join(dir, n), []byte("{}\n"), 0o640)
	}
	newHistory(dir).prune(mustTime("2026-12-14T12:00:00Z"))
	for n, want := range map[string]bool{"2026-09-14.jsonl": false, "2026-09-16.jsonl": true, "2026-12-14.jsonl": true, "notes.txt": true} {
		_, err := os.Stat(filepath.Join(dir, n))
		if (err == nil) != want {
			t.Fatalf("%s kept=%v, want %v", n, err == nil, want)
		}
	}
}

func TestEventsGoToHistoryAndAPI(t *testing.T) {
	b, h := routeBrain(t, "")
	b.mu.Lock()
	b.event(2, "5.5.5.5", "$ cat /etc/shadow")
	b.mu.Unlock()
	day := time.Now().UTC().Format("2006-01-02")
	if _, err := os.Stat(filepath.Join(b.cfg.DataDir, "events", day+".jsonl")); err != nil {
		t.Fatalf("event not saved: %v", err)
	}
	w := do(h, "GET", "/api/history?q=shadow", basicPW)
	var page historyPage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Events) != 1 || page.Events[0].IP != "5.5.5.5" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := do(h, "GET", "/api/history", ""); w.Code != 401 {
		t.Fatalf("history needs the password: %d", w.Code)
	}
	b.cfg.Public = true
	if w := do(h, "GET", "/public/api/history", ""); w.Code == 200 {
		t.Fatal("the public page has no history")
	}
}
