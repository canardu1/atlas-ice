package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Bots ask port 8080 for the same files as any web port: the bait is there too.
func TestPulsarPortServesTheWebBait(t *testing.T) {
	logs := captureLog(t)
	h := pulsarLures(map[string]bool{"bait": true, "wp": true, "pulsar": true})
	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		r.Host = "203.0.113.5:8080"
		h.ServeHTTP(w, r)
		return w
	}
	if w := get("/.env"); w.Code != 200 || !strings.Contains(w.Body.String(), "AWS_ACCESS_KEY_ID="+awsKeyID()) {
		t.Fatalf("/.env: %d %q", w.Code, w.Body.String())
	}
	if w := get("/wp-login.php"); w.Code != 200 || !strings.Contains(w.Body.String(), "loginform") {
		t.Fatalf("/wp-login.php: %d", w.Code)
	}
	if w := get("/admin/v2/clusters"); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Server"), "Jetty") {
		t.Fatalf("the Pulsar API must stay: %d %v", w.Code, w.Header())
	}
	if w := get("/nothing"); w.Code != 404 {
		t.Fatalf("/nothing: %d", w.Code)
	}
	post := httptest.NewRequest("POST", "/wp-login.php", strings.NewReader("log=admin&pwd=hunter2"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	go h.ServeHTTP(httptest.NewRecorder(), post) // answers one byte a second
	time.Sleep(200 * time.Millisecond)
	out := logs()
	for _, want := range []string{`"trap":"bait"`, "/.env on 203.0.113.5:8080", `"trap":"wp"`, "admin / hunter2 (try 1)", `"trap":"pulsar"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q in\n%s", want, out)
		}
	}
}

func TestPulsarPortWithoutBait(t *testing.T) {
	captureLog(t)
	w := httptest.NewRecorder()
	pulsarLures(map[string]bool{"pulsar": true}).ServeHTTP(w, httptest.NewRequest("GET", "/.env", nil))
	if w.Code != 404 {
		t.Fatalf("bait off: %d", w.Code)
	}
}
