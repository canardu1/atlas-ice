package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func routeBrain(t *testing.T, token string) (*brain, http.Handler) {
	t.Helper()
	b := newBrain(config{DataDir: t.TempDir(), DashUser: "admin", DashPass: "pw", ReportToken: token})
	dir := b.reportsDir()
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "2026-W49.md"), []byte("# report W49\n"), 0o640)
	os.WriteFile(filepath.Join(b.cfg.DataDir, "state.json.md"), []byte("secret"), 0o640)
	return b, b.routes()
}

func do(h http.Handler, method, path, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const basicPW = "Basic YWRtaW46cHc=" // admin:pw

func TestWeeklyWithPassword(t *testing.T) {
	_, h := routeBrain(t, "tok")
	w := do(h, "GET", "/api/weekly", basicPW)
	var list []reportInfo
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) != 1 || list[0].ID != "2026-W49" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestWeeklyWithToken(t *testing.T) {
	_, h := routeBrain(t, "tok")
	w := do(h, "GET", "/api/weekly/2026-W49.md", "Bearer tok")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown") || w.Body.String() != "# report W49\n" {
		t.Fatalf("%d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
	if l := do(h, "GET", "/api/weekly/latest.md", "Bearer tok"); l.Code != 200 || l.Body.String() != w.Body.String() {
		t.Fatalf("latest %d %q", l.Code, l.Body)
	}
}

func TestTokenScope(t *testing.T) {
	_, h := routeBrain(t, "tok")
	if w := do(h, "POST", "/api/weekly/now", "Bearer tok"); w.Code != 401 {
		t.Fatalf("now with token: %d", w.Code)
	}
	if w := do(h, "GET", "/api/state", "Bearer tok"); w.Code != 401 {
		t.Fatalf("state with token: %d", w.Code)
	}
	if w := do(h, "GET", "/api/weekly", "Bearer nope"); w.Code != 401 {
		t.Fatalf("wrong token: %d", w.Code)
	}
	if w := do(h, "POST", "/api/weekly/now", basicPW); w.Code != 200 || !strings.Contains(w.Body.String(), "weekly report") {
		t.Fatalf("now with password: %d", w.Code)
	}
	if w := do(h, "GET", "/api/weekly/now", basicPW); w.Code != 405 {
		t.Fatalf("GET now: %d", w.Code)
	}
}

func TestEmptyToken(t *testing.T) {
	_, h := routeBrain(t, "")
	if w := do(h, "GET", "/api/weekly", "Bearer "); w.Code != 401 {
		t.Fatalf("%d", w.Code)
	}
}

func TestBadID(t *testing.T) {
	_, h := routeBrain(t, "tok")
	for _, p := range []string{"/api/weekly/..%2Fstate.json.md", "/api/weekly/2026-49.md", "/api/weekly/../state.json.md", "/api/weekly/2026-W50.md"} {
		if w := do(h, "GET", p, basicPW); w.Code == 200 || w.Code == 401 || strings.Contains(w.Body.String(), "secret") {
			t.Fatalf("%s: %d %q", p, w.Code, w.Body)
		}
	}
}

func TestNoPublic(t *testing.T) {
	b, _ := routeBrain(t, "tok")
	b.cfg.Public = true
	if w := do(b.routes(), "GET", "/public/api/weekly", ""); w.Code == 200 && strings.Contains(w.Body.String(), "2026-W49") {
		t.Fatalf("public exposes reports: %d", w.Code)
	}
}

func TestDossierFeedOnly(t *testing.T) {
	b := testBrain(t)
	b.S.Feed = append(b.S.Feed,
		Event{T: "2026-12-14T11:28:15Z", Stage: 3, IP: "198.51.100.7", Msg: "banned by CrowdSec (crowdsecurity/ssh-bf)", CC: "CN", Country: "China"},
		Event{T: "2026-12-14T11:20:00Z", Stage: 1, IP: "198.51.100.9", Msg: "other"})
	d := lockedDossier(b, "198.51.100.7")
	if d == nil {
		t.Fatal("an IP seen only in the feed must get a dossier")
	}
	if d["seenOnly"] != true || d["country"] != "China" || d["banned"] != true {
		t.Fatalf("wrong dossier: %v", d)
	}
	tl, _ := d["timeline"].([]Beat)
	if len(tl) != 1 || tl[0].Msg != "banned by CrowdSec (crowdsecurity/ssh-bf)" {
		t.Fatalf("timeline: %v", d["timeline"])
	}
	if ab, _ := d["abuse"].(map[string]any); ab["enabled"] != false {
		t.Fatalf("no report without trap data: %v", d["abuse"])
	}
	if lockedDossier(b, "203.0.113.1") != nil {
		t.Fatal("an unknown IP has no dossier")
	}
}
