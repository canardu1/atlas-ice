package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func directive(csp, name string) string {
	for _, d := range strings.Split(csp, ";") {
		if f := strings.TrimSpace(d); f == name || strings.HasPrefix(f, name+" ") {
			return f
		}
	}
	return ""
}

func TestPagesCarryCSP(t *testing.T) {
	b := testBrain(t)
	b.cfg.Public = true
	b.cfg.DashUser, b.cfg.DashPass = "u", "p"
	h := b.routes()
	for path, page := range map[string][]byte{"/": indexHTML, "/charts": chartsHTML, "/lab": labHTML, "/machine": machineHTML, "/perimeter": perimeterHTML, "/cover": coverHTML, "/city": cityHTML, "/braindance": braindanceHTML, "/icebreaker": breakerHTML, "/public/": indexHTML, "/public/charts": chartsHTML, "/public/city": cityHTML} {
		r := httptest.NewRequest("GET", path, nil)
		r.SetBasicAuth("u", "p")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: status %d", path, w.Code)
		}
		csp := w.Header().Get("Content-Security-Policy")
		script := directive(csp, "script-src")
		if script == "" || strings.Contains(script, "unsafe") || strings.Contains(script, "*") {
			t.Errorf("%s: weak script-src %q", path, script)
		}
		blocks := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllSubmatch(page, -1)
		if len(blocks) == 0 {
			t.Fatalf("%s: no inline script found", path)
		}
		for _, m := range blocks {
			sum := sha256.Sum256(m[1])
			if want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(script, want) {
				t.Errorf("%s: script-src lacks %s", path, want)
			}
		}
		for d, want := range map[string]string{"default-src": "'none'", "object-src": "'none'", "base-uri": "'none'", "form-action": "'none'", "connect-src": "'self'"} {
			if got := directive(csp, d); got != d+" "+want {
				t.Errorf("%s: %s is %q", path, d, got)
			}
		}
		// the public page is made to be embedded (README, "Public showcase"); the dashboard is not
		want := "frame-ancestors 'none'"
		if strings.HasPrefix(path, "/public/") {
			want = ""
		}
		if got := directive(csp, "frame-ancestors"); got != want {
			t.Errorf("%s: frame-ancestors is %q, want %q", path, got, want)
		}
	}
}

func TestSafetyHeadersEverywhere(t *testing.T) {
	b := testBrain(t)
	b.cfg.DashPass = "p"
	h := b.routes()
	for _, path := range []string{"/", "/healthz", "/api/state", "/public/nope"} { // 401, 200, 401, 404
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: missing safety headers: %v", path, w.Header())
		}
	}
}

// The CSP blocks inline handlers, and an outside script must be pinned by hash.
func TestPagesFitTheCSP(t *testing.T) {
	for name, page := range map[string][]byte{"index": indexHTML, "charts": chartsHTML, "lab": labHTML, "machine": machineHTML, "perimeter": perimeterHTML, "cover": coverHTML, "city": cityHTML, "braindance": braindanceHTML, "icebreaker": breakerHTML} {
		if m := regexp.MustCompile(`<[a-zA-Z][^>]*\son[a-z]+\s*=`).Find(page); m != nil {
			t.Errorf("%s: inline handler %q", name, m)
		}
		for _, m := range regexp.MustCompile(`<script[^>]*\ssrc=[^>]*>`).FindAll(page, -1) {
			if s := string(m); !strings.Contains(s, `integrity="sha`) || !strings.Contains(s, `crossorigin="anonymous"`) {
				t.Errorf("%s: outside script without integrity: %s", name, s)
			}
		}
	}
}
