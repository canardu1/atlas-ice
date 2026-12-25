package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	canaryThiefIP = "203.0.113.7"
	canaryUserIP  = "198.51.100.9"
)

func canaryAlert(ip string, at time.Time) string {
	return fmt.Sprintf(`{"channel":"AWS API Key Token","token_type":"aws_keys","src_ip":%q,"token":"tok1","time":%q,"memo":"bait",`+
		`"manage_url":"https://canarytokens.example/manage?token=tok1&auth=TOPSECRET","additional_data":{"user_agent":"Python-urllib/3.14",`+
		`"aws_key_log_data":{"eventName":["ListFoundationModels"],"last_used":["x"]}}}`, ip, at.UTC().Format("2006-01-02 15:04:05")+" (UTC)")
}

func canaryPost(b *brain, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	b.routes().ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return w
}

func TestCanaryAlertFindsTheThief(t *testing.T) {
	b := testBrain(t)
	b.cfg.DashPass, b.cfg.Public = "x", true
	now := time.Now()
	b.onLure(`{"trap":"bait","ip":"` + canaryThiefIP + `","action":"file","detail":"/.env on 198.51.100.1"}`)
	b.onLure(`{"trap":"bait","ip":"203.0.113.8","action":"file","detail":"/.env.local on 198.51.100.1"}`) // holds no AWS key
	hook := canaryHook + b.canary.Secret

	private, public := make(chan []byte, 50), make(chan []byte, 50)
	b.clients[private], b.publicClients[public] = true, true
	if w := canaryPost(b, hook, canaryAlert(canaryUserIP, now)); w.Code != 200 {
		t.Fatalf("the hook said %d", w.Code)
	}
	canaryPost(b, hook, canaryAlert(canaryUserIP, now.Add(time.Minute))) // the same again
	if len(b.canary.Uses) != 1 || b.canary.Uses[0].N != 2 {
		t.Fatalf("two alerts of one try: %d uses", len(b.canary.Uses))
	}
	u := b.canary.Uses[0]
	if u.Action != "ListFoundationModels" || u.Agent != "Python-urllib/3.14" || u.IP != canaryUserIP {
		t.Fatalf("read as %+v", u)
	}
	who := b.canaryWho(u)
	if who == nil || who.IP != canaryThiefIP || who.File != "/.env" || who.Same || who.Others != 0 {
		t.Fatalf("thief %+v", who)
	}
	if b.S.Bans != 0 || len(b.pushed) != 0 && b.pushed[canaryUserIP] {
		t.Error("an alert banned someone")
	}
	if g := b.game(); g.KeysUsed != 1 || g.KeysTraced != 1 || g.Unlocked["key_used"] == "" {
		t.Errorf("game: used %d traced %d", g.KeysUsed, g.KeysTraced)
	}
	drain := func(c chan []byte) string {
		var s strings.Builder
		for len(c) > 0 {
			s.Write(<-c)
		}
		return s.String()
	}
	if got := drain(private); !strings.Contains(got, "Stolen AWS key used") || !strings.Contains(got, "event: canary") {
		t.Error("the private page was not told")
	}
	b.mu.Lock()
	b.broadcast("game", b.gameFor(false), b.gameFor(true))
	b.mu.Unlock()
	if got := drain(public); strings.Contains(got, "AWS key") || strings.Contains(got, "key_used") || strings.Contains(got, "It bites back") || strings.Contains(got, canaryUserIP) {
		t.Errorf("the public page was told: %s", got)
	}
	w := httptest.NewRecorder()
	b.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/public/api/state", nil))
	for _, no := range []string{"key_used", "key_traced", "stolen from the bait files", b.canary.Secret, canaryUserIP} {
		if strings.Contains(w.Body.String(), no) {
			t.Errorf("the public state shows %q", no)
		}
	}
	raw, _ := os.ReadFile(b.canaryFile())
	if strings.Contains(string(raw), "TOPSECRET") || strings.Contains(string(raw), "manage") {
		t.Error("the link that runs the token was kept")
	}
	if c := b.canaryOf(canaryThiefIP); c == nil || !strings.Contains(fmt.Sprint(jsonOf(c["led"])), canaryUserIP) {
		t.Errorf("the thief's card: %v", c)
	}
	if c := b.canaryOf(canaryUserIP); c == nil || !strings.Contains(jsonOf(c["used"]), "ListFoundationModels") {
		t.Errorf("the user's card: %v", c)
	}
}

func jsonOf(v any) string {
	j, _ := json.Marshal(v)
	return string(j)
}

func TestCanaryHookIsClosedToTheRest(t *testing.T) {
	b := testBrain(t)
	b.cfg.DashPass = "x"
	good := canaryHook + b.canary.Secret
	for _, p := range []string{canaryHook, canaryHook + "x", canaryHook + b.canary.Secret[:40], good + "0"} {
		if w := canaryPost(b, p, canaryAlert(canaryUserIP, time.Now())); w.Code != 404 {
			t.Errorf("%s said %d", p, w.Code)
		}
	}
	w := httptest.NewRecorder()
	b.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, good, nil))
	if w.Code != 404 || len(b.canary.Uses) != 0 {
		t.Errorf("a GET said %d", w.Code)
	}
	for _, p := range []string{"/api/canary", "/api/canary/add", "/api/canary/remove", "/api/canary/renew"} {
		if w := canaryPost(b, p, "{}"); w.Code != 401 {
			t.Errorf("%s is open: %d", p, w.Code)
		}
	}
	// the try Canarytokens makes when the token is created, and rubbish: 200, nothing filed
	test := `{"channel":"HTTP","token_type":"web","token":"a+test+token","src_ip":"127.0.0.1","memo":"Congrats! The newly saved webhook works","manage_url":"http://example.com/test/url/for/webhook"}`
	if w := canaryPost(b, good, test); w.Code != 200 || b.canary.Heard == 0 || len(b.canary.Uses) != 0 {
		t.Errorf("the test alert: %d, heard %d, %d uses", w.Code, b.canary.Heard, len(b.canary.Uses))
	}
	for _, x := range []string{"", "nonsense", `[1]`, `{}`, strings.Repeat("a", canaryBodyMax+10)} {
		if w := canaryPost(b, good, x); w.Code != 200 || len(b.canary.Uses) != 0 {
			t.Errorf("%.20q: %d, %d uses", x, w.Code, len(b.canary.Uses))
		}
	}
}

func TestCanaryParse(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	u, _, ok := canaryParse([]byte(`{"token_type":"aws_keys","token":"t","key_id":"AKIAEXAMPLE","public_location":"https://example.com/paste\u0007","exposed_time":"2026-12-25 11:00:00 (UTC)","manage_url":"https://x/?auth=1"}`), now)
	if !ok || u.Kind != "exposed" || u.Where != "https://example.com/paste" || u.IP != "" || u.At != now.Add(-time.Hour).Unix() {
		t.Errorf("exposed: %+v", u)
	}
	u, _, ok = canaryParse([]byte(`{"token_type":"aws_keys","token":"t","src_ip":"198.51.100.9","time":"rubbish","additional_data":{"useragent":"aws-cli","aws_key_log_data":{"service_used":"bedrock","safety_net":["True"]}}}`), now)
	if !ok || u.Action != "bedrock" || u.Agent != "aws-cli" || u.At != now.Unix() {
		t.Errorf("service: %+v", u)
	}
	if u, _, _ = canaryParse([]byte(`{"token":"t","time":"1999-01-01 00:00:00 (UTC)"}`), now); u.At != now.Unix() {
		t.Error("a time long gone was believed")
	}
}

func TestCanaryByHand(t *testing.T) {
	b := testBrain(t)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	stolen := time.Date(2026, 12, 24, 20, 29, 30, 0, time.UTC)
	b.canaryWeb(stolen.Add(-50*time.Hour), "203.0.113.50", "/.aws/credentials on x")
	b.canaryWeb(stolen, canaryThiefIP, "/.env on x")
	b.canaryWeb(stolen.Add(24*time.Hour), "203.0.113.60", "/.env on x") // after
	if err := b.canaryManual("2026-12-24 20:31", "185.220.101.5", "ListFoundationModels", "Python-urllib/3.14", now); err != nil {
		t.Fatal(err)
	}
	if err := b.canaryManual("2026-12-24 20:32:00 (UTC)", "185.220.101.6", "ListFoundationModels", "", now); err != nil {
		t.Fatal(err)
	}
	if err := b.canaryManual("2026-12-24 20:31", "185.220.101.5", "ListFoundationModels", "", now); err != errCanaryTwin {
		t.Errorf("twice: %v", err)
	}
	for _, x := range [][2]string{{"yesterday", "185.220.101.5"}, {"2027-01-01 10:00", "185.220.101.5"}, {"2026-12-24 20:31", "10.0.0.1"}, {"2026-12-24 20:31", "x"}} {
		if b.canaryManual(x[0], x[1], "", "", now) == nil {
			t.Errorf("%v was taken", x)
		}
	}
	for _, u := range b.canary.Uses {
		if w := b.canaryWho(u); w == nil || w.IP != canaryThiefIP || w.Others != 1 {
			t.Errorf("thief of %s: %+v", u.IP, w)
		}
	}
	// a key that came with an alert through the address was made after it
	if w := b.canaryWho(&canaryUse{Kind: "used", IP: "185.220.101.7", At: stolen.Add(time.Hour).Unix()}); w != nil {
		t.Errorf("an old theft explains a new key: %+v", w)
	}
	// who uses the key itself is no likely thief but the thief
	b.canaryWeb(stolen.Add(-time.Hour), "185.220.101.5", "/.env on x")
	if w := b.canaryWho(b.canary.Uses[0]); !w.Same || w.Others != 0 {
		t.Errorf("same address: %+v", w)
	}
}

func TestCanaryReads(t *testing.T) {
	b := testBrain(t)
	at := time.Now()
	for i := 0; i < 3; i++ {
		b.canaryShell(at, canaryThiefIP, "cat /root/.aws/credentials", "[default]\naws_access_key_id = AKIAEXAMPLEEXAMPLE12\naws_secret_access_key = "+strings.Repeat("aB3/", 10))
	}
	b.canaryShell(at, canaryThiefIP, "ls -la /root/.aws", "credentials  config")
	b.canaryWeb(at, "127.0.0.1", "/.env on x")
	b.canaryWeb(at, "203.0.113.9", "/api_keys.txt on x")
	if len(b.canary.Reads) != 1 || b.canary.Reads[0].File != "/root/.aws/credentials" || b.canary.Reads[0].Via != "shell" {
		t.Errorf("reads: %+v", b.canary.Reads)
	}
}

func TestCanaryBackfillOnce(t *testing.T) {
	b := testBrain(t)
	dir := t.TempDir()
	day := time.Now().Add(-48 * time.Hour).UTC()
	lures, shell := filepath.Join(dir, "lures.log"), filepath.Join(dir, "beelzebub.log")
	os.WriteFile(lures, []byte(fmt.Sprintf("{\"action\":\"file\",\"detail\":\"/.env on x\",\"ip\":%q,\"t\":%q,\"trap\":\"bait\"}\n", canaryThiefIP, day.Format(time.RFC3339))), 0o600)
	out, _ := json.Marshal("AWS_SECRET_ACCESS_KEY=" + strings.Repeat("aB3/", 10))
	os.WriteFile(shell, []byte(fmt.Sprintf("{\"event\":{\"DateTime\":%q,\"SourceIp\":%q,\"Command\":\"cat /srv/app/.env\",\"CommandOutput\":%s}}\n", day.Add(-time.Hour).Format(time.RFC3339), canaryUserIP, out)), 0o600)
	b.canaryBackfill(shell, lures)
	if len(b.canary.Reads) != 2 || b.canary.Reads[0].File != "/srv/app/.env" || b.canary.Since != day.Add(-time.Hour).Unix() {
		t.Fatalf("reads %+v since %d", b.canary.Reads, b.canary.Since)
	}
	b.canaryBackfill(shell, lures)
	key := b.canary.Secret
	b.canaryLoad()
	if len(b.canary.Reads) != 2 || b.canary.Secret != key {
		t.Errorf("after a restart: %d reads", len(b.canary.Reads))
	}
}
