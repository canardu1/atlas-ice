package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestShareableURLs(t *testing.T) {
	for _, u := range []string{"http://94.102.61.22/b/amd64", "https://cdn.evil.example/x.sh", "http://1.2.3.4:81/i"} {
		if !shareable(u) {
			t.Fatalf("%s should be shareable", u)
		}
	}
	for _, u := range []string{"ftp://x/y", "http://x/", "not a url", "http://"} {
		if shareable(u) {
			t.Fatalf("%s should not be shareable", u)
		}
	}
}

func TestURLhausQueueDedupesAndRespectsFlag(t *testing.T) {
	b := testBrain(t)
	b.cfg.URLhausSubmit = false
	b.queueURLhaus("1.2.3.4", "http://94.102.61.22/b/amd64")
	if len(b.urlhausQ) != 0 {
		t.Fatal("off means off")
	}
	b.cfg.URLhausSubmit = true
	b.queueURLhaus("1.2.3.4", "http://94.102.61.22/b/amd64")
	b.queueURLhaus("1.2.3.4", "http://94.102.61.22/b/amd64")
	b.queueURLhaus("1.2.3.4", "http://94.102.61.22/b/arm")
	if len(b.urlhausQ) != 2 {
		t.Fatalf("each URL queues once, got %d", len(b.urlhausQ))
	}
}

func TestURLhausSubmitsOnceAndReports(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		io.WriteString(w, `{"query_status":"ok"}`)
	}))
	defer srv.Close()
	t.Setenv("URLHAUS_URL", srv.URL+"/")

	b := testBrain(t)
	b.cfg.URLhausSubmit = true
	b.cfg.URLhausDaily = 100
	b.queueURLhaus("9.9.9.9", "http://94.102.61.22/b/amd64")
	b.urlhausTick()
	if !strings.Contains(got, "url=http%3A%2F%2F94.102.61.22%2Fb%2Famd64") || !strings.Contains(got, "threat=malware_download") {
		t.Fatalf("bad submission: %q", got)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var found bool
	for _, e := range b.S.Feed {
		if e.Kind == "report" && strings.Contains(e.Msg, "URLhaus") {
			found = true
		}
	}
	if !found {
		t.Fatal("a URLhaus submission should leave a report-kind event")
	}
}

func TestURLhausDailyCap(t *testing.T) {
	b := testBrain(t)
	b.cfg.URLhausSubmit = true
	b.cfg.URLhausDaily = 1
	b.urlhausDay = "" // force the day's counter
	b.queueURLhaus("9.9.9.9", "http://94.102.61.22/b/a")
	b.queueURLhaus("9.9.9.9", "http://94.102.61.22/b/b")
	t.Setenv("URLHAUS_URL", "http://127.0.0.1:1/") // unreachable: cap is hit before the post matters
	b.urlhausTick()
	if len(b.urlhausQ) != 1 {
		t.Fatalf("one post a day leaves the rest queued: %d", len(b.urlhausQ))
	}
}
