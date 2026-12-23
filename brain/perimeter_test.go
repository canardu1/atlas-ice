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
