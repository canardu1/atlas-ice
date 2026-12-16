package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGalahGateBudgets(t *testing.T) {
	g := newGalahGate(3, 2)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if !g.allow("1.1.1.1", "/a", now) || !g.allow("1.1.1.1", "/b", now) {
		t.Fatal("the first two new paths of an IP must pass")
	}
	if g.allow("1.1.1.1", "/c", now) {
		t.Fatal("a third new path from the same IP must be refused (per-IP cap 2)")
	}
	if !g.allow("1.1.1.1", "/a", now) {
		t.Fatal("a path already sent is served from Galah's cache: always free")
	}
	if !g.allow("2.2.2.2", "/c", now) {
		t.Fatal("another IP still fits the daily cap")
	}
	if g.allow("3.3.3.3", "/d", now) {
		t.Fatal("the fourth new path of the day must be refused (daily cap 3)")
	}
	if !g.allow("3.3.3.3", "/d", now.Add(24*time.Hour)) {
		t.Fatal("budgets reset the next day")
	}
}

func TestGalahGateForgetsOldPaths(t *testing.T) {
	g := newGalahGate(10, 10)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	g.allow("1.1.1.1", "/a", now)
	later := now.Add(galahCacheTTL + time.Hour)
	g.allow("1.1.1.1", "/a", later)
	if !g.seen["/a"].Equal(later) || g.total != 1 || g.perIP["1.1.1.1"] != 1 {
		t.Fatalf("a path past Galah's cache lifetime must be booked again: seen=%v total=%d", g.seen["/a"], g.total)
	}
}

// a fake Galah that echoes what it received
func fakeCompanion(t *testing.T) (*httptest.Server, chan *http.Request) {
	got := make(chan *http.Request, 4)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Clone(r.Context())
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "nginx/1.18.0") // what an LLM might invent
		io.WriteString(w, "<html>generated</html>")
	}))
	t.Cleanup(s.Close)
	return s, got
}

func TestUnknownPathGoesToGalahWithRealClient(t *testing.T) {
	gs, got := fakeCompanion(t)
	t.Setenv("GALAH_URL", gs.URL)
	h := webLures(map[string]bool{"maze": true})
	req := httptest.NewRequest("GET", "http://victim.example/actuator/env?x=1", nil)
	req.RemoteAddr = "203.0.113.7:4444"
	req.Header.Set("X-Atlas-Client", "6.6.6.6") // the attacker's own claim is never passed on
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "generated") {
		t.Fatalf("unknown path not answered by Galah: %d %q", rec.Code, rec.Body.String())
	}
	if v := rec.Header().Values("Server"); len(v) != 1 || v[0] != "Apache/2.4.41 (Ubuntu)" {
		t.Fatalf("the companion's answer must wear the bait server's Server header only: %q", v)
	}
	r := <-got
	if r.Header.Get("X-Atlas-Client") != "203.0.113.7" {
		t.Fatalf("real client not forwarded: %q", r.Header.Get("X-Atlas-Client"))
	}
	if r.Header.Get("X-Forwarded-For") != "" {
		t.Fatal("X-Forwarded-For would reach the LLM prompt")
	}
	if r.Host != "victim.example" || r.URL.RequestURI() != "/actuator/env?x=1" {
		t.Fatalf("host or path changed: %s %s", r.Host, r.URL.RequestURI())
	}
}

func TestKnownPathsNeverReachGalah(t *testing.T) {
	gs, got := fakeCompanion(t)
	t.Setenv("GALAH_URL", gs.URL)
	h := webLures(map[string]bool{"maze": true})
	req := httptest.NewRequest("GET", "/archive/2019/", nil)
	req.RemoteAddr = "203.0.113.7:4444"
	h.ServeHTTP(httptest.NewRecorder(), req)
	select {
	case r := <-got:
		t.Fatalf("the maze path went to Galah: %s", r.URL)
	default:
	}
}

func TestGalahDownFallsBackTo404(t *testing.T) {
	gs, _ := fakeCompanion(t)
	url := gs.URL
	gs.Close()
	t.Setenv("GALAH_URL", url)
	h := webLures(map[string]bool{})
	req := httptest.NewRequest("GET", "/nothing-here", nil)
	req.RemoteAddr = "203.0.113.8:4444"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("Galah down must look like a plain 404, got %d", rec.Code)
	}
}

func TestNoGalahMeans404(t *testing.T) {
	t.Setenv("GALAH_URL", "")
	h := webLures(map[string]bool{})
	req := httptest.NewRequest("GET", "/nothing-here", nil)
	req.RemoteAddr = "203.0.113.9:4444"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestGalahCacheMatchesTheUnit(t *testing.T) {
	unit, err := os.ReadFile("../systemd/atlas-ice-galah.service")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("--cache-duration %d ", int(galahCacheTTL.Hours()))
	if !strings.Contains(string(unit), want) {
		t.Fatalf("Galah's unit must cache for as long as the gate assumes: %q missing", want)
	}
}
