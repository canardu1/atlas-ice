package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A fake CrowdSec LAPI: records the alerts the brain posts and answers decisions
// queries from a table the test controls.
type fakeLAPI struct {
	srv    *httptest.Server
	mu     sync.Mutex
	alerts []map[string]any
	dels   []string
	decs   map[string][]csDecision
}

func newFakeLAPI(t *testing.T) *fakeLAPI {
	t.Helper()
	f := &fakeLAPI{decs: map[string][]csDecision{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/watchers/login", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"token": "tok", "expire": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	})
	mux.HandleFunc("POST /v1/alerts", func(w http.ResponseWriter, r *http.Request) {
		var a []map[string]any
		json.NewDecoder(r.Body).Decode(&a)
		f.mu.Lock()
		f.alerts = append(f.alerts, a...)
		f.mu.Unlock()
		w.Write([]byte(`[]`))
	})
	mux.HandleFunc("GET /v1/decisions", func(w http.ResponseWriter, r *http.Request) {
		// like the real LAPI: reading decisions is a bouncer route, the
		// watcher's JWT gets 403
		if r.Header.Get("X-Api-Key") != "k" {
			w.WriteHeader(403)
			w.Write([]byte(`{"message":"access forbidden"}`))
			return
		}
		f.mu.Lock()
		out := append([]csDecision{}, f.decs[r.URL.Query().Get("ip")]...)
		f.mu.Unlock()
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("DELETE /v1/decisions/{id}", func(w http.ResponseWriter, r *http.Request) {
		// deleting is a watcher route: JWT only
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(403)
			return
		}
		f.mu.Lock()
		f.dels = append(f.dels, r.PathValue("id"))
		ip := ""
		for v, ds := range f.decs {
			for i, d := range ds {
				if d.ID == atoi(r.PathValue("id")) {
					ip = v
					ds = append(ds[:i], ds[i+1:]...)
				}
			}
		}
		if ip != "" {
			f.decs[ip] = f.decs[ip][:0]
		}
		f.mu.Unlock()
		w.WriteHeader(200)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func (f *fakeLAPI) lastAlert(t *testing.T) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.alerts) == 0 {
		t.Fatal("no alert posted to the LAPI")
	}
	return f.alerts[len(f.alerts)-1]
}

func banBrain(t *testing.T, f *fakeLAPI) *brain {
	t.Helper()
	return newBrain(config{DataDir: t.TempDir(), DashUser: "admin", CSURL: f.srv.URL,
		CSMachineID: "atlas-ice-brain", CSMachinePW: "pw", CSBouncerKey: "k",
		BanDuration: "24h", SessionIdleMin: 15, ShellPort: 2223, TelnetPort: 23})
}

func TestManualBanPostsDecision(t *testing.T) {
	f := newFakeLAPI(t)
	b := banBrain(t, f)
	b.verifyDelay = time.Hour // no async verify in this test

	if err := b.manualBan("198.51.100.7", "4h", "tested by hand"); err != nil {
		t.Fatalf("manualBan: %v", err)
	}
	a := f.lastAlert(t)
	if a["scenario"] != "atlas-ice/manual" {
		t.Fatalf("scenario %v", a["scenario"])
	}
	decs, _ := a["decisions"].([]any)
	d := decs[0].(map[string]any)
	if d["type"] != "ban" || d["value"] != "198.51.100.7" || d["duration"] != "4h" {
		t.Fatalf("decision %v", d)
	}
	if !b.pushed["198.51.100.7"] {
		t.Fatal("ip not remembered as banned")
	}
}

func TestManualBanRejects(t *testing.T) {
	f := newFakeLAPI(t)
	b := banBrain(t, f)
	if err := b.manualBan("198.51.100.7", "13 days", ""); err == nil {
		t.Fatal("a free-form duration must be refused")
	}
	b.mu.Lock()
	b.allowIPs["198.51.100.9"] = true
	b.mu.Unlock()
	if err := b.manualBan("198.51.100.9", "4h", ""); err == nil {
		t.Fatal("an allowlisted IP must not be bannable")
	}
	b.pushed["198.51.100.8"] = true
	if err := b.manualBan("198.51.100.8", "4h", ""); err == nil {
		t.Fatal("an already banned IP must not be re-banned")
	}
}

func TestUnbanDeletesDecisions(t *testing.T) {
	f := newFakeLAPI(t)
	f.decs["198.51.100.7"] = []csDecision{{ID: 41, Type: "ban", Scope: "Ip", Value: "198.51.100.7"}}
	b := banBrain(t, f)
	b.banned["198.51.100.7"] = true

	if err := b.unban("198.51.100.7"); err != nil {
		t.Fatalf("unban: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.dels) != 1 || f.dels[0] != "41" {
		t.Fatalf("deleted %v", f.dels)
	}
	if b.banned["198.51.100.7"] || b.pushed["198.51.100.7"] {
		t.Fatal("local ban flags not cleared")
	}
	var ev *Event
	for i := range b.S.Feed {
		if b.S.Feed[i].Kind == "unban" {
			ev = &b.S.Feed[i]
		}
	}
	if ev == nil {
		t.Fatal("no unban event in the feed")
	}
}

func TestBanStateReadsCrowdSec(t *testing.T) {
	f := newFakeLAPI(t)
	f.decs["198.51.100.7"] = []csDecision{{ID: 9, Type: "ban", Scope: "Ip", Value: "198.51.100.7", Duration: "23h41m", Scenario: "atlas-ice/manual"}}
	b := banBrain(t, f)

	st := b.banState("198.51.100.7")
	if !st.Active || st.Left != "23h41m" || st.Scenario != "atlas-ice/manual" {
		t.Fatalf("banState %v", st)
	}
	if st := b.banState("198.51.100.99"); !st.Known || st.Active {
		t.Fatalf("a never-banned IP must be known and not active: %v", st)
	}
	b.cfg.CSBouncerKey = "" // the key that reads decisions
	b.banCache = map[string]*banStat{}
	if st := b.banState("198.51.100.7"); st.Known {
		t.Fatal("without CrowdSec the state must be unknown, not \"not banned\"")
	}
}

func TestVerifyBanReportsMissingDecision(t *testing.T) {
	f := newFakeLAPI(t) // the LAPI answers but lists no decision: the ban did not take
	b := banBrain(t, f)
	b.pushed["198.51.100.7"] = true
	b.wk.Bans++
	b.verifyBan("198.51.100.7", "ssh", 10*time.Millisecond)

	if b.pushed["198.51.100.7"] {
		t.Fatal("a failed ban must free the IP for a new ban")
	}
	if b.wk.Bans != 0 {
		t.Fatalf("the phantom ban is still counted: %d", b.wk.Bans)
	}
	var ev *Event
	for i := range b.S.Feed {
		if b.S.Feed[i].Kind == "error" {
			ev = &b.S.Feed[i]
		}
	}
	if ev == nil || !strings.Contains(ev.Msg, "no decision") {
		t.Fatalf("no error event about the missing decision: %+v", b.S.Feed)
	}
	if b.S.Stages[2] != 0 {
		t.Fatal("our own error event must not count as a stage-3 attack")
	}
}

func TestReportEventIsNotABan(t *testing.T) {
	b := testBrain(t)
	b.emit(Event{T: time.Now().UTC().Format(time.RFC3339), Stage: 3, IP: "198.51.100.7", Kind: "report", Msg: "reported to AbuseIPDB (confidence 87%)"})
	if b.S.Stages[2] != 0 {
		t.Fatal("a report must not count as a ban-stage event")
	}
	if b.S.Feed[0].Kind != "report" {
		t.Fatalf("kind lost in the feed: %+v", b.S.Feed[0])
	}
}

func TestIdleSessionSweep(t *testing.T) {
	b := testBrain(t)
	b.cfg.SessionIdleMin = 15
	// only the idle rule here: on Linux the real /proc/net/tcp has no such
	// connections and would close s2 as "lost"
	orig := readTCPRemotes
	defer func() { readTCPRemotes = orig }()
	readTCPRemotes = func(ports map[int]bool) map[netip.Addr]map[int]bool { return nil }
	b.mu.Lock()
	b.sessions["s1"] = &session{ip: "198.51.100.7", start: time.Now().Add(-20 * time.Minute), cmds: []Cmd{{Cmd: "w", Out: "x"}}, proto: "ssh"}
	b.sessions["s2"] = &session{ip: "198.51.100.8", start: time.Now(), cmds: []Cmd{{Cmd: "id"}}, proto: "ssh"}
	b.sweepSessions(time.Now())
	if b.sessions["s1"] != nil {
		t.Fatal("an idle session was not closed")
	}
	if b.sessions["s2"] == nil {
		t.Fatal("an active session was swept away")
	}
	b.mu.Unlock()
	var ev *Event
	for i := range b.S.Feed {
		if strings.Contains(b.S.Feed[i].Msg, "nothing typed") {
			ev = &b.S.Feed[i]
		}
	}
	if ev == nil {
		t.Fatal("no event records the idle close")
	}
	if b.wk.SessionSecs == nil || len(b.wk.SessionSecs) != 1 {
		t.Fatalf("the closed session was not accounted: %+v", b.wk.SessionSecs)
	}
}

func TestLostConnectionSweep(t *testing.T) {
	b := testBrain(t)
	b.cfg.SessionIdleMin = 60
	b.cfg.ShellPort = 2223
	orig := readTCPRemotes
	defer func() { readTCPRemotes = orig }()
	readTCPRemotes = func(ports map[int]bool) map[netip.Addr]map[int]bool {
		return map[netip.Addr]map[int]bool{netip.MustParseAddr("198.51.100.8"): {2223: true}}
	}
	b.mu.Lock()
	b.sessions["s1"] = &session{ip: "198.51.100.7", start: time.Now(), cmds: []Cmd{{Cmd: "w"}}, proto: "ssh"}
	b.sessions["s2"] = &session{ip: "198.51.100.8", start: time.Now(), cmds: []Cmd{{Cmd: "w"}}, proto: "ssh"}
	b.sweepSessions(time.Now())
	lost := b.sessions["s1"] == nil
	live := b.sessions["s2"] != nil
	b.mu.Unlock()
	if !lost {
		t.Fatal("a session whose TCP connection is gone was not closed")
	}
	if !live {
		t.Fatal("a session with a live connection was closed")
	}
	var ev *Event
	for i := range b.S.Feed {
		if strings.Contains(b.S.Feed[i].Msg, "connection is gone") {
			ev = &b.S.Feed[i]
		}
	}
	if ev == nil {
		t.Fatal("no event records the lost connection")
	}
}

func TestSweepDisabledWithoutProc(t *testing.T) {
	b := testBrain(t)
	b.cfg.SessionIdleMin = 60
	orig := readTCPRemotes
	defer func() { readTCPRemotes = orig }()
	readTCPRemotes = func(ports map[int]bool) map[netip.Addr]map[int]bool { return nil }
	b.mu.Lock()
	b.sessions["s1"] = &session{ip: "198.51.100.7", start: time.Now(), proto: "ssh"}
	b.sweepSessions(time.Now())
	ok := b.sessions["s1"] != nil
	b.mu.Unlock()
	if !ok {
		t.Fatal("without connection data nothing must be closed")
	}
}

func TestProcNetTCPParse(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tcp")
	// one ESTABLISHED conn from 1.2.3.4 to local port 2223, one to another port, one closing
	os.WriteFile(p, []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:08AF 04030201:9C40 01 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 20 0 0 10 -1
   1: 0100007F:1F90 04030201:9C40 01 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 20 0 0 10 -1
   2: 0100007F:08AF 05060708:9C40 08 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 20 0 0 10 -1
`), 0o644)
	out := map[netip.Addr]map[int]bool{}
	if !parseProcNet(p, false, map[int]bool{2223: true}, out) {
		t.Fatal("could not read the table")
	}
	if !out[netip.MustParseAddr("1.2.3.4")][2223] {
		t.Fatalf("the established conn was missed: %v", out)
	}
	if out[netip.MustParseAddr("5.6.7.8")][2223] {
		t.Fatal("a non-established conn was counted")
	}
}

func TestBanClosesSessionsAndKicks(t *testing.T) {
	f := newFakeLAPI(t)
	b := banBrain(t, f)
	b.cfg.KickFile = filepath.Join(b.cfg.DataDir, "kick-request.json")
	b.verifyDelay = time.Hour

	b.mu.Lock()
	b.sessions["s1"] = &session{ip: "198.51.100.7", start: time.Now(), cmds: []Cmd{{Cmd: "w"}}, proto: "ssh"}
	b.sessions["s2"] = &session{ip: "203.0.113.9", start: time.Now(), cmds: []Cmd{{Cmd: "w"}}, proto: "ssh"}
	b.open["198.51.100.7"] = 2
	b.mu.Unlock()

	if err := b.manualBan("198.51.100.7", "4h", ""); err != nil {
		t.Fatalf("manualBan: %v", err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sessions["s1"] != nil {
		t.Fatal("the banned attacker's session stayed open")
	}
	if b.sessions["s2"] == nil {
		t.Fatal("someone else's session was closed")
	}
	raw, err := os.ReadFile(b.cfg.KickFile)
	if err != nil || !strings.Contains(string(raw), `"ip":"198.51.100.7"`) {
		t.Fatalf("no kick request was left for the helper: %v %q", err, raw)
	}
	if b.wk.SessionSecs == nil || len(b.wk.SessionSecs) != 1 {
		t.Fatal("the kicked session was not accounted")
	}
}

func TestHumanClientFlagged(t *testing.T) {
	b := testBrain(t)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1","Client":"SSH-2.0-PuTTY_Release_0.81"}}`)
	b.mu.Lock()
	s := b.sessions["s1"]
	lv := b.liveView()
	b.mu.Unlock()
	if s == nil || len(s.humanWhy) == 0 || !strings.Contains(s.humanWhy[0], "PuTTY") {
		t.Fatalf("the human client was not flagged: %+v", s)
	}
	if len(lv) != 1 || !lv[0].Human || len(lv[0].HumanWhy) == 0 {
		t.Fatalf("the live view does not show the human: %+v", lv)
	}
	if p := b.findProfile("198.51.100.7"); !p.Tags["human"] || len(p.HumanWhy) == 0 {
		t.Fatalf("the profile does not remember the human: %+v", p)
	}
}

func TestHumanBanSetting(t *testing.T) {
	f := newFakeLAPI(t)
	b := banBrain(t, f)
	b.cfg.HumanBan = true
	b.verifyDelay = time.Hour

	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1","Client":"SSH-2.0-PuTTY_Release_0.81"}}`)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := len(f.alerts)
		f.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	a := f.lastAlert(t)
	if a["scenario"] != "atlas-ice/honeypot-ban" {
		t.Fatalf("the human was not banned: %v", a["scenario"])
	}
}

func TestBotClientNotFlagged(t *testing.T) {
	b := testBrain(t)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1","Client":"SSH-2.0-libssh_0.9.6"}}`)
	b.mu.Lock()
	s := b.sessions["s1"]
	lv := b.liveView()
	b.mu.Unlock()
	if s.humanWhy != nil || len(lv) != 1 || lv[0].Human {
		t.Fatal("a bot client was flagged as human")
	}
}

func TestBanUnbanRoutes(t *testing.T) {
	f := newFakeLAPI(t)
	b := banBrain(t, f)
	b.cfg.DashPass = "pw"
	b.verifyDelay = time.Hour
	h := b.routes()

	post := func(path, body string, atlas bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Authorization", basicPW)
		if atlas {
			r.Header.Set("X-Atlas", "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := post("/api/ban", `{"ip":"198.51.100.7","duration":"4h"}`, false); w.Code != 405 {
		t.Fatalf("ban without the dashboard header: %d", w.Code)
	}
	if w := post("/api/ban", `{"ip":"198.51.100.7","duration":"4h","reason":"x"}`, true); w.Code != 200 {
		t.Fatalf("ban: %d %s", w.Code, w.Body)
	}
	if w := post("/api/ban", `{"ip":"198.51.100.7","duration":"4h"}`, true); w.Code != 400 {
		t.Fatalf("re-ban must fail: %d", w.Code)
	}
	f.decs["198.51.100.7"] = []csDecision{{ID: 7, Type: "ban", Scope: "Ip", Value: "198.51.100.7"}}
	if w := post("/api/unban", `{"ip":"198.51.100.7"}`, true); w.Code != 200 {
		t.Fatalf("unban: %d %s", w.Code, w.Body)
	}
	if w := post("/api/ban", `{"ip":"198.51.100.7","duration":"bogus"}`, true); w.Code != 400 {
		t.Fatalf("bad duration must fail: %d", w.Code)
	}
}

func TestDossierBanStatus(t *testing.T) {
	f := newFakeLAPI(t)
	f.decs["198.51.100.7"] = []csDecision{{ID: 5, Type: "ban", Scope: "Ip", Value: "198.51.100.7", Duration: "20h"}}
	b := banBrain(t, f)
	b.cfg.DashPass = "pw"
	h := b.routes()
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1","Client":"SSH-2.0-PuTTY_Release_0.81"}}`)

	r := httptest.NewRequest("GET", "/api/dossier?ip=198.51.100.7", nil)
	r.Header.Set("Authorization", basicPW)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("dossier %d", w.Code)
	}
	var d map[string]any
	json.Unmarshal(w.Body.Bytes(), &d)
	ban, _ := d["ban"].(map[string]any)
	if ban["active"] != true || ban["left"] != "20h" {
		t.Fatalf("the dossier does not show the live ban: %v", d["ban"])
	}
	if hu, _ := d["human"].([]any); len(hu) == 0 {
		t.Fatalf("the dossier does not say why it is a human: %v", d["human"])
	}
}

// CrowdSec signs its logins with a key it makes at every start: after a reload
// the token the brain keeps is worth nothing, and the ban that meets it must not
// be lost.
func TestBanAfterCrowdSecReload(t *testing.T) {
	var mu sync.Mutex
	key, logins, alerts, dels := "new", 0, 0, 0
	broken := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v1/watchers/login":
			logins++
			json.NewEncoder(w).Encode(map[string]string{"token": key, "expire": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
		case r.URL.Path == "/v1/decisions":
			w.Write([]byte(`[{"id":7,"scope":"Ip","type":"ban","value":"203.0.113.5"}]`))
		case broken || r.Header.Get("Authorization") != "Bearer "+key:
			w.WriteHeader(401)
			w.Write([]byte(`{"code":401,"message":"signature is invalid"}`))
		case r.Method == "POST":
			var a []map[string]any
			if json.NewDecoder(r.Body).Decode(&a); len(a) != 1 {
				t.Errorf("the second try carries %d alerts", len(a))
			}
			alerts++
			w.WriteHeader(201)
			w.Write([]byte(`["1"]`))
		case r.Method == "DELETE":
			dels++
		}
	}))
	defer srv.Close()
	b := testBrain(t)
	b.cfg.CSURL, b.cfg.CSMachinePW, b.cfg.CSBouncerKey = srv.URL, "x", "k"
	stale := func() { b.token, b.tokenExp = "old", time.Now().Add(time.Hour) }

	stale()
	if err := b.pushAlert("203.0.113.5", "x", "atlas-ice/manual", "1h"); err != nil || alerts != 1 || logins != 1 {
		t.Fatalf("ban: %v, %d alerts, %d logins", err, alerts, logins)
	}
	stale()
	if err := b.unban("203.0.113.5"); err != nil || dels != 1 || logins != 2 {
		t.Fatalf("unban: %v, %d deleted, %d logins", err, dels, logins)
	}
	// refused with a fresh login too: one more try and no more
	broken = true
	stale()
	if err := b.pushAlert("203.0.113.5", "x", "atlas-ice/manual", "1h"); err == nil || logins != 3 {
		t.Fatalf("refused twice: %v, %d logins", err, logins)
	}
}
