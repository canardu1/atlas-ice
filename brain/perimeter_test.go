package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func perimeterFixture(t *testing.T, b *brain, now int64, touched string) {
	t.Helper()
	b.cfg.PerimeterFile = filepath.Join(t.TempDir(), "perimeter.json")
	s := fmt.Sprintf(`{"v":1,"now":%d,"since":5,"ssh":{"ok":true},"shield":{},"av":{"name":""},"patch":{},"certs":{},"trip":{},"alerts":[{"level":"warn","text":"x"}],"touched":%s}`, now, touched)
	if err := os.WriteFile(b.cfg.PerimeterFile, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPerimeterStates(t *testing.T) {
	b := testBrain(t)
	now := time.Now()
	b.cfg.PerimeterFile = filepath.Join(t.TempDir(), "none.json")
	if v := b.perimeterView(now); v.State != "missing" {
		t.Fatalf("no file: %+v", v)
	}
	b.cfg.PerimeterOff = true
	if v := b.perimeterView(now); v.State != "off" || len(v.Alerts) != 0 {
		t.Fatalf("turned off: %+v", v)
	}
	b.cfg.PerimeterOff = false
	perimeterFixture(t, b, now.Unix()-30, `{}`)
	if v := b.perimeterView(now); v.State != "ok" || len(v.Alerts) != 1 || string(v.SSH) != `{"ok":true}` {
		t.Fatalf("fresh: %+v", v)
	}
	perimeterFixture(t, b, now.Unix()-600, `{}`)
	v := b.perimeterView(now)
	if v.State != "stale" || v.Alerts[0].Level != "bad" {
		t.Fatalf("a silent collector must be an alarm: %+v", v)
	}
	os.WriteFile(b.cfg.PerimeterFile, []byte(`{"v":1,`), 0o600)
	if v := b.perimeterView(now); v.State != "broken" || v.Alerts[0].Level != "bad" {
		t.Fatalf("damaged file: %+v", v)
	}
	os.WriteFile(b.cfg.PerimeterFile, []byte(`{"v":2,"now":9}`), 0o600)
	if v := b.perimeterView(now); v.State != "broken" {
		t.Fatalf("unknown version: %+v", v)
	}
}

func TestPerimeterCrossover(t *testing.T) {
	b := testBrain(t)
	now := time.Now()
	at := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339) }
	b.S.Profiles = map[string]*Profile{}
	b.S.Profiles["198.51.100.1"] = &Profile{IP: "198.51.100.1", Name: "Rusty Crab", CC: "NL", Country: "Netherlands", Traps: 4, First: at(-48 * time.Hour), Last: at(-time.Hour)}
	b.S.Profiles["198.51.100.2"] = &Profile{IP: "198.51.100.2", Name: "Late Moth", Traps: 1, First: at(-time.Hour), Last: at(-time.Hour)}
	b.S.Profiles["198.51.100.3"] = &Profile{IP: "198.51.100.3", Name: "Only Traps"}
	u := now.Unix()
	perimeterFixture(t, b, u, fmt.Sprintf(`{"198.51.100.1":{"ssh":[3,%d,%d],"web":[1,%d,%d]},"198.51.100.2":{"mail":[2,%d,%d]},"203.0.113.9":{"web":[1,%d,%d]}}`,
		u-3600, u-10, u-90000, u-90000, u-7200, u-7000, u-5, u-5))
	v := b.perimeterView(now)
	if v.Real != 3 || v.Both != 2 || len(v.Cross) != 2 {
		t.Fatalf("totals: %+v", v)
	}
	c := v.Cross[0]
	if c.IP != "198.51.100.1" || c.Name != "Rusty Crab" || !c.TrapFirst || len(c.Services) != 2 || c.Services[0].ID != "ssh" || c.Services[0].N != 3 {
		t.Fatalf("first: %+v", c)
	}
	if v.Cross[1].TrapFirst {
		t.Fatal("this one came to the real mail an hour before the trap")
	}
	j, _ := json.Marshal(v)
	if s := string(j); len(s) == 0 || strings.Contains(s, "203.0.113.9") || strings.Contains(s, "touched") {
		t.Fatalf("addresses that never met a trap must stay out: %s", s)
	}
}

// An address whose card is gone still counts: the event log remembers it.
func TestPerimeterCrossoverFromTheLog(t *testing.T) {
	b := testBrain(t)
	now := time.Now()
	at := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339) }
	b.hist.add(Event{T: at(-72 * time.Hour), Stage: 2, IP: "198.51.100.8", Msg: "found the open Redis"})
	b.hist.add(Event{T: at(-72 * time.Hour), Stage: 3, IP: "198.51.100.9", Msg: "banned by CrowdSec (crowdsecurity/ssh-bf)"})
	u := now.Unix()
	perimeterFixture(t, b, u, fmt.Sprintf(`{"198.51.100.8":{"web":[1,%d,%d]},"198.51.100.9":{"web":[1,%d,%d]}}`, u-60, u-60, u-60, u-60))
	if v := b.perimeterView(now); v.Both != 1 || v.Cross[0].IP != "198.51.100.8" || !v.Cross[0].TrapFirst {
		t.Fatalf("a ban on a real service is not a visit to a trap: %+v", v.Cross)
	}
	b.hist.add(Event{T: at(0), Stage: 1, IP: "198.51.100.9", Msg: "trapped in the fake SSH banner"})
	if v := b.perimeterView(now); v.Both != 2 {
		t.Fatalf("new events are added as they come: %+v", v.Cross)
	}
}

func refusedFixture(t *testing.T, b *brain, now int64, refused string) {
	t.Helper()
	perimeterFixture(t, b, now, `{}`)
	raw, _ := os.ReadFile(b.cfg.PerimeterFile)
	os.WriteFile(b.cfg.PerimeterFile, []byte(strings.TrimSuffix(string(raw), "}")+`,"refused":`+refused+`}`), 0o600)
}

func TestPerimeterRefused(t *testing.T) {
	b := testBrain(t)
	now := time.Now()
	u := now.Unix()
	at := func(s int64) string { return time.Unix(u+s, 0).UTC().Format(time.RFC3339) }
	b.hist.add(Event{T: at(-9000), Stage: 2, IP: "198.51.100.1", Msg: "got into the fake shell"})
	b.hist.add(Event{T: at(-9000), Stage: 1, IP: "198.51.100.2", Msg: "trapped in the fake SSH banner"})
	b.hist.add(Event{T: at(-10), Stage: 2, IP: "198.51.100.3", Msg: "got into the fake shell"})
	b.S.Nets = map[string]*NetInfo{"a": {Start: "185.220.100.0", End: "185.220.100.255", Org: "The Shadowserver Foundation, Inc.", Country: "us", At: at(0)}}
	refusedFixture(t, b, u, fmt.Sprintf(`{"198.51.100.1":[4,%d,%d,0],"198.51.100.2":[1,%d,%d,0],"198.51.100.3":[1,%d,%d,0],"185.220.100.7":[1,%d,%d,0],"3.3.3.3":[1,%d,%d,1],"5.5.5.5":[1,%d,%d,0]}`,
		u-8000, u-7000, u-600, u-600, u-500, u-500, u-400, u-400, u-300, u-300, u-200, u-200))
	v := b.perimeterView(now)
	got := ""
	for _, r := range v.Refused {
		got += fmt.Sprintf("%s=%s/%s/%v ", r.IP, r.Order, r.Who, r.Own)
	}
	want := "198.51.100.1=shell//false 5.5.5.5=//false 3.3.3.3=//true 185.220.100.7=/Shadowserver/false 198.51.100.3=real//false 198.51.100.2=trap//false "
	if got != want || v.RefusedAll != 6 {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if r := v.Refused[3]; !r.Scan || r.CC != "US" {
		t.Fatalf("research scanner: %+v", r)
	}
	if strings.Join(b.rdapQueue, " ") != "5.5.5.5" {
		t.Fatalf("asked about %v: the owner's address must stay out", b.rdapQueue)
	}
	b.rdapQueue, b.rdapQueued = nil, nil
	b.perimeterView(now.Add(time.Minute))
	if len(b.rdapQueue) != 0 {
		t.Fatal("not asked again every minute")
	}
	if n := len(v.Alerts); n != 2 || v.Alerts[1].Text != "1 address went from the fake shell to your real SSH" || v.Alerts[1].Level != "warn" {
		t.Fatalf("alerts: %+v", v.Alerts)
	}
	b.allowIPs = map[string]bool{"198.51.100.1": true}
	if v := b.perimeterView(now); len(v.Alerts) != 1 || !b.realPathOf("198.51.100.1").Allowed {
		t.Fatalf("the owner trying the traps raises no alarm: %+v", v.Alerts)
	}
	b.allowIPs = nil
	// it knocked on the real door, then found the fake shell, then came back
	b.hist.add(Event{T: at(-5000), Stage: 2, IP: "198.51.100.4", Msg: "got into the fake shell"})
	refusedFixture(t, b, u, fmt.Sprintf(`{"198.51.100.2":[1,%d,%d,0],"198.51.100.4":[4,%d,%d,0]}`, u-60, u-60, u-6000, u-4000))
	if v := b.perimeterView(now); len(v.Alerts) != 2 || v.Refused[0].Order != "back" || b.realPathOf("198.51.100.4").Order != "back" {
		t.Fatalf("back from the fake shell: %+v %+v", v.Alerts, v.Refused)
	}
	refusedFixture(t, b, u, fmt.Sprintf(`{"198.51.100.1":[4,%d,%d,0]}`, u-90000, u-90000))
	if v := b.perimeterView(now); len(v.Alerts) != 1 {
		t.Fatalf("the alarm ends after a day, and wants the fake shell first: %+v", v.Alerts)
	}
}

func TestDossierOfTheRealDoor(t *testing.T) {
	b := testBrain(t)
	u := time.Now().Unix()
	at := func(s int64) string { return time.Unix(u+s, 0).UTC().Format(time.RFC3339) }
	b.hist.add(Event{T: at(-9000), Stage: 2, IP: "198.51.100.1", Msg: "got into the fake shell", CC: "NL", Country: "Netherlands"})
	b.hist.add(Event{T: at(-9000), Stage: 2, IP: "198.51.100.11", Msg: "found the open Redis"})
	refusedFixture(t, b, u, fmt.Sprintf(`{"198.51.100.1":[4,%d,%d,0],"203.0.113.8":[1,%d,%d,0],"3.3.3.3":[1,%d,%d,1]}`, u-8000, u-7000, u-60, u-60, u-60, u-60))
	d := b.fullDossier("203.0.113.8")
	r, _ := d["real"].(*realPath)
	if r == nil || r.Order != "" || r.TrapFirst != 0 || r.Since == "" || len(r.Services) != 1 || !r.Services[0].Refused || d["seenOnly"] != true || d["gone"] != nil {
		t.Fatalf("never in a trap: %+v %+v", d, r)
	}
	d = b.fullDossier("198.51.100.1")
	r = d["real"].(*realPath)
	if r.Order != "shell" || r.Shell != u-9000 || d["gone"] != true || d["country"] != "Netherlands" || len(d["timeline"].([]Beat)) != 1 {
		t.Fatalf("fake shell first: %+v %+v", d, r)
	}
	if d = b.fullDossier("3.3.3.3"); d["abuse"] != nil || !d["real"].(*realPath).Own {
		t.Fatalf("nobody is asked about the owner's address: %+v", d)
	}
	if d = b.fullDossier("198.51.100.11"); d["real"] != nil || d["gone"] != true {
		t.Fatalf("a card that is gone comes back from the log: %+v", d)
	}
	if d = b.fullDossier("203.0.113.99"); d != nil {
		t.Fatalf("nothing known: %+v", d)
	}
	b.cfg.PerimeterOff = true
	if d = b.fullDossier("203.0.113.8"); d != nil {
		t.Fatalf("monitor turned off: %+v", d)
	}
}

func TestPerimeterIsPrivate(t *testing.T) {
	b, h := routeBrain(t, "tok")
	b.cfg.Public = true
	for _, p := range []string{"/perimeter", "/perimeter.html", "/api/perimeter"} {
		if w := do(h, "GET", p, ""); w.Code != 401 {
			t.Errorf("%s without password: %d", p, w.Code)
		}
		if w := do(h, "GET", p, "Bearer tok"); w.Code != 401 {
			t.Errorf("%s with the report token: %d", p, w.Code)
		}
		if w := do(h, "GET", p, basicPW); w.Code != 200 {
			t.Errorf("%s with password: %d", p, w.Code)
		}
		if w := do(h, "GET", "/public"+p, ""); w.Code != 404 {
			t.Errorf("/public%s: %d", p, w.Code)
		}
	}
}
