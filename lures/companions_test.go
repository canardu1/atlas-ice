package main

import (
	"bytes"
	"compress/gzip"
	"context"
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
	if v := rec.Header().Values("Server"); len(v) != 1 || v[0] != "Apache/2.4.52 (Ubuntu)" {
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

// The model likes to say Content-Encoding: gzip over a body in plain text. A
// client believes it and shows nothing.
func TestGalahsFalseGzipIsNotPassedOn(t *testing.T) {
	const body = `{"clusters":[{"id":"prod-cluster-01"}]}`
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	io.WriteString(z, body)
	z.Close()
	for _, enc := range []string{"gzip", "br", "GZIP"} {
		for _, real := range []bool{false, true} {
			if real && enc == "br" {
				continue
			}
			gs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", enc)
				if real {
					w.Write(packed.Bytes())
				} else {
					io.WriteString(w, body)
				}
			}))
			front := httptest.NewServer(companionProxy(gs.URL, "X-Atlas-Client", 5*time.Second, 0))
			for _, accept := range []string{"", "gzip"} {
				req, _ := http.NewRequest("GET", front.URL+"/admin/v2/clusters", nil)
				if accept != "" {
					req.Header.Set("Accept-Encoding", accept)
				}
				resp, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatalf("%s real=%v accept=%q: the answer is cut: %v", enc, real, accept, err)
				}
				if real { // truly packed: passed on as it is
					if resp.Header.Get("Content-Encoding") != enc || !bytes.Equal(got, packed.Bytes()) {
						t.Fatalf("a real gzip was changed: %q %d bytes", resp.Header.Get("Content-Encoding"), len(got))
					}
				} else if string(got) != body || resp.Header.Get("Content-Encoding") != "" {
					t.Fatalf("%s accept=%q: %q encoding %q", enc, accept, got, resp.Header.Get("Content-Encoding"))
				}
			}
			front.Close()
			gs.Close()
		}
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

func TestSecretPaths(t *testing.T) {
	for _, p := range []string{"/.env.backup", "/app/.env", "/config.json", "/.aws/config", "/.git/HEAD",
		"/backup.zip", "/site.tar.gz", "/db.sqlite", "/.ssh/id_rsa", "/config/database.yml", "/.npmrc",
		"/.htpasswd", "/secrets.yaml", "/wp-config.php.old", "/credentials.json", "/docker-compose.yml"} {
		if !secretPath(p) {
			t.Errorf("%s is what secret thieves fetch", p)
		}
	}
	for _, p := range []string{"/", "/index.php", "/actuator/env", "/admin/login", "/favicon.ico", "/robots.txt", "/api/v1/users", "/sitemap.xml"} {
		if secretPath(p) {
			t.Errorf("%s is not a secrets file: Galah's job", p)
		}
	}
}

func TestSecretPathsGoToGoPot(t *testing.T) {
	gs, galahGot := fakeCompanion(t)
	ps, potGot := fakeCompanion(t)
	t.Setenv("GALAH_URL", gs.URL)
	t.Setenv("GOPOT_URL", ps.URL)
	h := webLures(map[string]bool{"bait": true})
	req := httptest.NewRequest("GET", "/.env.backup", nil)
	req.RemoteAddr = "203.0.113.7:4444"
	req.Header.Set("X-Forwarded-For", "6.6.6.6") // from the internet: never believed
	h.ServeHTTP(httptest.NewRecorder(), req)
	select {
	case r := <-potGot:
		if r.Header.Get("X-Forwarded-For") != "203.0.113.7" {
			t.Fatalf("go-pot must get the real client only: %q", r.Header.Get("X-Forwarded-For"))
		}
	default:
		t.Fatal("a secrets path did not reach go-pot")
	}
	select {
	case <-galahGot:
		t.Fatal("a secrets path cost an LLM call")
	default:
	}
	// our own bait files, with the canary keys, are never handed over
	req = httptest.NewRequest("GET", "/.aws/credentials", nil)
	req.RemoteAddr = "203.0.113.7:4444"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "aws_access_key_id") {
		t.Fatal("the canary bait file must stay ours")
	}
	select {
	case <-potGot:
		t.Fatal("the canary bait file went to go-pot")
	default:
	}
}

func TestNoGoPotSecretsGoToGalah(t *testing.T) {
	gs, galahGot := fakeCompanion(t)
	t.Setenv("GALAH_URL", gs.URL)
	t.Setenv("GOPOT_URL", "")
	h := webLures(map[string]bool{})
	req := httptest.NewRequest("GET", "/config.json", nil)
	req.RemoteAddr = "203.0.113.7:4444"
	h.ServeHTTP(httptest.NewRecorder(), req)
	select {
	case <-galahGot:
	default:
		t.Fatal("without go-pot, Galah answers secrets paths too")
	}
}

// go-pot must never face the internet, nor believe X-Forwarded-For from it.
func TestGoPotConfigIsLocal(t *testing.T) {
	c, err := os.ReadFile("../config/gopot.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"  host: 127.0.0.1\n  network: \"tcp4\"\n  trusted_proxies: \"127.0.0.1\"\n", "ftp_server:\n  enabled: false\n"} {
		if !strings.Contains(string(c), want) {
			t.Fatalf("config/gopot.yml lacks %q", want)
		}
	}
}

// Only a path nothing answers is logged as missing: "path".
func TestMissSaysWhoAnswered(t *testing.T) {
	f, err := os.Create(t.TempDir() + "/events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	old := L.f
	L.f = f
	t.Cleanup(func() { L.f = old; f.Close() })
	gs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/nobody" {
			io.WriteString(w, "<h1>404 Not Found</h1>")
			return
		}
		io.WriteString(w, "<html>generated</html>")
	}))
	t.Cleanup(gs.Close)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()

	for _, c := range []struct{ galah, gopot, path, by string }{
		{"", "", "/phpinfo.php", "fixed"},
		{"", "", "/unknown", "path"},
		{gs.URL, "", "/actuator/env", "ai"},
		{gs.URL, "", "/nobody", "path"},
		{down.URL, "", "/unknown", "path"},
		{"", gs.URL, "/backup.zip", "tarpit"},
		{"", down.URL, "/backup.zip", "path"},
	} {
		t.Setenv("GALAH_URL", c.galah)
		t.Setenv("GOPOT_URL", c.gopot)
		if err := f.Truncate(0); err != nil {
			t.Fatal(err)
		}
		f.Seek(0, io.SeekStart)
		req := httptest.NewRequest("GET", c.path, nil)
		webLures(map[string]bool{}).ServeHTTP(httptest.NewRecorder(), req)
		log, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if got := string(log); strings.Count(got, `"miss"`) != 1 || !strings.Contains(got, `"action":"`+c.by+`"`) {
			t.Errorf("%s (galah %q, gopot %q): want one miss line by %q, got %s", c.path, c.galah, c.gopot, c.by, got)
		}
	}
}

// A visitor who leaves before the companion answers says nothing about the page.
func TestMissOfAVisitorWhoLeft(t *testing.T) {
	asked := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	for _, c := range []struct{ galah, gopot, path, by string }{
		{slow.URL, "", "/actuator/env", "ai"},
		{"", slow.URL, "/backup.zip", "tarpit"},
	} {
		t.Setenv("GALAH_URL", c.galah)
		t.Setenv("GOPOT_URL", c.gopot)
		ctx, leave := context.WithCancel(context.Background())
		go func() {
			<-asked
			leave()
		}()
		var by []string
		req := httptest.NewRequest("GET", c.path, nil).WithContext(ctx)
		loadCompanions().miss(httptest.NewRecorder(), req, "198.51.100.7", func(s string) { by = append(by, s) })
		if len(by) != 1 || by[0] != c.by {
			t.Errorf("%s: want one note of %q, got %q", c.path, c.by, by)
		}
	}
}
