package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func apiBrain(t *testing.T) (*brain, func(method, path, auth, body string) (int, map[string]any)) {
	t.Helper()
	b := newBrain(config{DataDir: t.TempDir(), DashUser: "admin", DashPass: "pw", Public: true, ShellPort: 2223, WebPort: 8088,
		Lures: "redis,wp,bait,smtp", Ports: map[string]int{"tarpit": 22, "redis": 6379, "smtp": 25, "es": 9200}})
	h := b.routes()
	return b, func(method, path, auth, body string) (int, map[string]any) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if auth == basicPW {
			r.Header.Set("X-Atlas", "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
}

func TestBreakerAPIDoesNotExistWithoutARun(t *testing.T) {
	_, call := apiBrain(t)
	for _, p := range []string{"pair", "link", "progress", "finish"} {
		for _, auth := range []string{"", basicPW, "Bearer x"} {
			for _, m := range []string{"GET", "POST"} {
				if c, _ := call(m, "/api/breaker/v1/"+p, auth, `{"code":"AAAA-AAAA-AAAA"}`); c != 404 {
					t.Errorf("%s %s %q: %d", m, p, auth, c)
				}
			}
		}
	}
	if c, _ := call("GET", "/public/api/breaker", "", ""); c != 404 {
		t.Errorf("public: %d", c)
	}
	for _, p := range []string{"", "/code", "/stop"} {
		if c, _ := call("POST", "/api/breaker"+p, "", ""); c != 401 {
			t.Errorf("%q without password: %d", p, c)
		}
	}
}

func TestBreakerAPINeedsTheDashboardHeader(t *testing.T) {
	b, _ := apiBrain(t)
	for _, p := range []string{"code", "stop"} {
		if w := do(b.routes(), "POST", "/api/breaker/"+p, basicPW); w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s from another site: %d", p, w.Code)
		}
	}
}

func TestBreakerAPIWholeRun(t *testing.T) {
	b, call := apiBrain(t)
	_, made := call("POST", "/api/breaker/code", basicPW, "")
	code, _ := made["code"].(string)
	if _, v := call("GET", "/api/breaker", basicPW, ""); v["state"] != "waiting" || strings.Contains(fmt.Sprint(v), code) || code == "" {
		t.Fatalf("%v", v)
	}
	if c, _ := call("POST", "/api/breaker/v1/pair", "", `{"code":"AAAA-AAAA-AAAA"}`); c != 404 {
		t.Fatalf("wrong code: %d", c)
	}
	c, p := call("POST", "/api/breaker/v1/pair", "", `{"code":"`+code+`"}`)
	if c != 200 || p["shellPort"] != 2223.0 || p["maxCommands"] != 300.0 {
		t.Fatalf("%d %v", c, p)
	}
	ids := []string{}
	for _, x := range p["traps"].([]any) {
		m := x.(map[string]any)
		ids = append(ids, fmt.Sprintf("%v:%v:%v", m["id"], m["name"], m["port"]))
	}
	if got := strings.Join(ids, " "); got != "tarpit:SSH tarpit:22 ssh:Fake shell:2223 redis:Redis:6379 smtp:Mail (SMTP):25 web:Web decoys:8088" {
		t.Fatal(got)
	}
	tok := "Bearer " + p["token"].(string)
	if c, _ := call("GET", "/api/state", tok, ""); c != 401 {
		t.Fatalf("the token opens the dashboard: %d", c)
	}
	if c, _ := call("GET", "/api/breaker/v1/link", basicPW, ""); c != 401 {
		t.Fatalf("the password opens the test: %d", c)
	}
	if _, l := call("GET", "/api/breaker/v1/link", tok, ""); l["ready"] != false {
		t.Fatalf("%v", l)
	}
	word := p["nonce"].(string) + "abcd2345"
	b.readers()["shell"](fmt.Sprintf(`{"event":{"Protocol":"SSH","SourceIp":%q,"Status":"Stateless","User":%q}}`, tester, word))
	if _, l := call("GET", "/api/breaker/v1/link", tok, ""); l["ready"] != true || fmt.Sprint(l["words"]) != "["+word+"]" {
		t.Fatalf("%v", l)
	}
	c, r := call("POST", "/api/breaker/v1/progress", tok, `{"events":[{"trap":"ssh","layer":1,"kind":"ask","text":"id\u001b[31m\nx"},{"trap":"ssh","layer":3,"kind":"betrayed","text":"clock"},{"trap":"ssh","layer":3,"kind":"held","text":"file"},{"trap":"nope","layer":1,"kind":"held","text":"x"},{"trap":"redis","layer":9,"kind":"held","text":"x"},{"trap":"redis","layer":1,"kind":"<b>","text":"x"}]}`)
	if c != 200 || r["stop"] != false {
		t.Fatalf("%d %v", c, r)
	}
	_, v := call("GET", "/api/breaker", basicPW, "")
	feed := v["feed"].([]any)
	if v["state"] != "running" || len(feed) != 4 || strings.ContainsAny(feed[1].(map[string]any)["text"].(string), "\x1b\n") {
		t.Fatalf("%v", v)
	}
	if got := fmt.Sprint(v["results"]); got != "map[ssh:map[3:betrayed]]" { // a later success does not undo it
		t.Fatal(got)
	}
	if c, _ := call("POST", "/api/breaker/v1/finish", tok, `{"report":{"held":4},"markdown":"# Report"}`); c != 200 {
		t.Fatal(c)
	}
	_, v = call("GET", "/api/breaker", basicPW, "")
	if v["state"] != "ended" || v["why"] != "done" || v["markdown"] != "# Report" {
		t.Fatalf("%v", v)
	}
	if newBrain(b.cfg).brkView(time.Now())["markdown"] != "# Report" {
		t.Fatal("the report was lost with the restart")
	}
}

func TestBreakerAPIStop(t *testing.T) {
	b, call := apiBrain(t)
	_, made := call("POST", "/api/breaker/code", basicPW, "")
	call("POST", "/api/breaker/stop", basicPW, "")
	if c, _ := call("POST", "/api/breaker/v1/pair", "", `{"code":"`+made["code"].(string)+`"}`); c != 404 {
		t.Fatalf("a cancelled code works: %d", c)
	}
	_, made = call("POST", "/api/breaker/code", basicPW, "")
	_, p := call("POST", "/api/breaker/v1/pair", "", `{"code":"`+made["code"].(string)+`"}`)
	b.brkLink(tester, time.Now())
	if c, _ := call("POST", "/api/breaker/code", basicPW, ""); c != 409 {
		t.Fatalf("a code during a run: %d", c)
	}
	call("POST", "/api/breaker/stop", basicPW, "")
	if _, r := call("POST", "/api/breaker/v1/progress", "Bearer "+p["token"].(string), `{"events":[]}`); r["stop"] != true || r["why"] != "stopped" {
		t.Fatalf("%v", r)
	}
}

func TestBreakerAPILimits(t *testing.T) {
	b, call := apiBrain(t)
	now := time.Now()
	token, _, _ := b.brkPair(b.brkNewCode(now), now)
	tok := "Bearer " + token
	if c, _ := call("POST", "/api/breaker/v1/finish", tok, `{"markdown":"`+strings.Repeat("x", 300<<10)+`"}`); c != 400 {
		t.Fatalf("too long: %d", c)
	}
	ev := `{"trap":"ssh","layer":1,"kind":"ask","text":"` + strings.Repeat("y", 2000) + `"}`
	for i := 0; i < 11; i++ {
		if c, _ := call("POST", "/api/breaker/v1/progress", tok, `{"events":[`+strings.Repeat(ev+",", 49)+ev+`]}`); c != 200 {
			t.Fatal(c)
		}
	}
	if len(b.brkFeed) != brkFeedMax || len([]rune(b.brkFeed[0].Text)) > 300 {
		t.Fatalf("%d", len(b.brkFeed))
	}
	if c, _ := call("POST", "/api/breaker/v1/progress", tok, `{"events":[`+strings.Repeat(ev+",", 50)+ev+`]}`); c != 400 {
		t.Fatalf("51 events: %d", c)
	}
}
