package main

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func wlGet(path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	weblogic(w, httptest.NewRequest("GET", path, nil))
	return w
}

// The console answers like a WebLogic login page and logs the probe.
func TestWebLogicProbe(t *testing.T) {
	logged := captureLog(t)
	w := wlGet("/console/login/LoginForm.jsp")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "WebLogic") {
		t.Fatalf("%d %s", w.Code, w.Body.String()[:80])
	}
	w = wlGet("/favicon.ico")
	if w.Code != 404 {
		t.Fatalf("random paths 404 like the real console: %d", w.Code)
	}
	out := logged()
	if strings.Count(out, `"action":"probe"`) != 2 || !strings.Contains(out, `"trap":"weblogic"`) {
		t.Fatalf("both requests must log a probe:\n%s", out)
	}
}

// The CVE-2020-14882 traversal and the wls-wsat XMLDecoder path log "exploit".
func TestWebLogicExploitPaths(t *testing.T) {
	logged := captureLog(t)
	for _, p := range []string{
		"/console/css/%252e%252e%252fconsole.portal?_nfpb=true&_pageLabel=handle",
		"/console/images/%252e%252e%252fconsole.portal",
		"/wls-wsat/CoordinatorPortType",
		"/bea_wls_internal/getSessionId.jsp",
	} {
		wlGet(p)
	}
	out := logged()
	if strings.Count(out, `"action":"exploit"`) != 4 {
		t.Fatalf("all four exploit paths must log exploit, got\n%s", out)
	}
}

// Console logins are counted so the brain can ban the hammer. The answer
// drips for minutes by design, so the request runs in the background and the
// test only waits for the log line, which is written first.
func TestWebLogicLoginCounted(t *testing.T) {
	logged := captureLog(t)
	waitFor := func(s string) {
		for i := 0; i < 200; i++ {
			if strings.Contains(logged(), s) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("want %q in log:\n%s", s, logged())
	}
	for n := 1; n <= 3; n++ {
		r := httptest.NewRequest("POST", "/console/j_security_check", strings.NewReader("j_username=weblogic&j_password=welcome1"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		go weblogic(httptest.NewRecorder(), r)
		waitFor(fmt.Sprintf("(try %d)", n))
	}
	out := logged()
	if !strings.Contains(out, `"action":"login","detail":"weblogic / welcome1 (try 3)"`) {
		t.Fatalf("login attempts are counted:\n%s", out)
	}
}

func pulsarReq(method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	pulsar(w, httptest.NewRequest(method, path, nil))
	return w
}

// Reads answer with plausible Pulsar admin data and log "list".
func TestPulsarLists(t *testing.T) {
	logged := captureLog(t)
	w := pulsarReq("GET", "/admin/v2/clusters")
	if w.Code != 200 || !strings.Contains(w.Body.String(), MachineHostname) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = pulsarReq("GET", "/admin/v2/functions/public/default")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "invoice-export") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = pulsarReq("GET", "/admin/v2/nonexistent/x")
	if w.Code != 404 {
		t.Fatalf("unknown resources 404: %d", w.Code)
	}
	out := logged()
	if strings.Count(out, `"trap":"pulsar"`) != 3 || strings.Count(out, `"action":"list"`) != 3 {
		t.Fatalf("three lists:\n%s", out)
	}
}

// A function upload is code execution: log "upload", a delete "delete", other
// writes "write" — the brain bans on all three.
func TestPulsarWrites(t *testing.T) {
	logged := captureLog(t)
	w := pulsarReq("PUT", "/admin/v2/functions/public/default/ransom-fn")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "created") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	pulsarReq("DELETE", "/admin/v2/namespaces/public/default")
	pulsarReq("POST", "/admin/v2/clusters/backup-office")
	out := logged()
	for _, want := range []string{`"action":"upload","detail":"PUT /admin/v2/functions/public/default/ransom-fn"`,
		`"action":"delete","detail":"/admin/v2/namespaces/public/default"`,
		`"action":"write","detail":"POST /admin/v2/clusters/backup-office"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("want %q in log:\n%s", want, out)
		}
	}
}

// /healthz and the Actuator paths answer UP and log web/health on the shared
// web port; /health stays the MCP answer when the AI lures are on.
func TestHealthEndpoint(t *testing.T) {
	logged := captureLog(t)
	h := webLures(map[string]bool{"bait": true})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/actuator/health", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"UP"`) || !strings.Contains(w.Body.String(), "MariaDB") {
		t.Fatalf("%d %s", w.Code, w.Body.String()[:120])
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	out := logged()
	if strings.Count(out, `"action":"health","detail":"/`) != 2 || !strings.Contains(out, `"trap":"web"`) {
		t.Fatalf("both health probes logged:\n%s", out)
	}
}

// AI-key and data baits are served and logged as bait grabs.
func TestAIDataBaits(t *testing.T) {
	logged := captureLog(t)
	h := webLures(map[string]bool{"bait": true})
	for _, p := range []string{"/.env.local", "/api_keys.txt", "/customers.csv", "/backup.sql"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api_keys.txt", nil))
	if !strings.Contains(w.Body.String(), aiKey()) || !strings.Contains(w.Body.String(), anthropicKey()) {
		t.Fatalf("the bait AI keys must be in the file: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/customers.csv", nil))
	if !strings.Contains(w.Body.String(), "Valderana") {
		t.Fatalf("the data bait carries the billing customers: %s", w.Body.String()[:120])
	}
	out := logged()
	if strings.Count(out, `"trap":"bait"`) != 6 {
		t.Fatalf("every grab is a bait hit:\n%s", out)
	}
}
