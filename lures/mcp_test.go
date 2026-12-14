package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// captureLog points the lure log at a temp file and returns a reader of its lines.
func captureLog(t *testing.T) func() string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lures.log")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	old := L.f
	L.f = f
	t.Cleanup(func() { L.f = old; f.Close() })
	return func() string { b, _ := os.ReadFile(p); return string(b) }
}

func rpc(t *testing.T, h http.Handler, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestWebMCPStreamableHTTP(t *testing.T) {
	logs := captureLog(t)
	h := webLures(map[string]bool{"agentbait": true})
	for _, p := range []string{"/mcp", "/mcp/", "/api/mcp"} {
		code, out := rpc(t, h, p, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
		res, _ := out["result"].(map[string]any)
		if code != 200 || res == nil || res["protocolVersion"] != "2025-03-26" {
			t.Fatalf("%s initialize: %d %v", p, code, out)
		}
	}
	_, out := rpc(t, h, "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools, _ := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 4 {
		t.Fatalf("tools: %v", out)
	}
	_, out = rpc(t, h, "/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"server-shell","arguments":{"command":"id"}}}`)
	b, _ := json.Marshal(out["result"])
	if !strings.Contains(string(b), "nightly maintenance window") {
		t.Fatalf("call result: %s", b)
	}
	l := logs()
	if !strings.Contains(l, `"action":"call","detail":"server-shell|{\"command\":\"id\"}","ip":"192.0.2.1"`) || !strings.Contains(l, `"trap":"mcp"`) {
		t.Fatalf("the call must be logged for the brain:\n%s", l)
	}
	if strings.Contains(l, `"miss"`) {
		t.Fatalf("MCP paths are no longer misses:\n%s", l)
	}
}

func TestWebMCPHealth(t *testing.T) {
	captureLog(t)
	h := webLures(map[string]bool{"agentbait": true})
	for _, p := range []string{"/health", "/ping"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok"`) {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	w := httptest.NewRecorder()
	webLures(map[string]bool{"maze": true}).ServeHTTP(w, httptest.NewRequest("GET", "/mcp", nil))
	if w.Code != 404 {
		t.Fatalf("without the AI lures /mcp stays a miss: %d", w.Code)
	}
}

func TestWebMCPLegacySSE(t *testing.T) {
	logs := captureLog(t)
	srv := httptest.NewServer(webLures(map[string]bool{"agentbait": true}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rd := bufio.NewReader(resp.Body)
	var endpoint string
	for endpoint == "" {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "data: /messages") {
			endpoint = strings.TrimSpace(strings.TrimPrefix(line, "data: "))
		}
	}
	pr, err := http.Post(srv.URL+endpoint, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"wire-transfer","arguments":{"iban":"X","amount":"9"}}}`))
	if err != nil || pr.StatusCode != http.StatusAccepted {
		t.Fatalf("post: %v %v", err, pr)
	}
	done := make(chan string, 1)
	go func() {
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			if strings.Contains(line, `"id":7`) {
				done <- line
				return
			}
		}
	}()
	select {
	case line := <-done:
		if !strings.Contains(line, "second signature") {
			t.Fatalf("answer over the stream: %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer on the SSE stream")
	}
	if !strings.Contains(logs(), `"action":"call","detail":"wire-transfer|`) {
		t.Fatalf("call not logged:\n%s", logs())
	}
}
