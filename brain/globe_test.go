package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGlobeDots(t *testing.T) {
	for i, f := range []int{66, 90, 132, 174} {
		raw, err := globeFS.ReadFile(fmt.Sprintf("public/globe/%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			F         int
			CC, Names []string
			Runs      []int
			Ex        []float64
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		// 255 is the "no country" slot of the page's colour table
		if d.F != f || d.F%3 != 0 || len(d.CC) != len(d.Names) || len(d.CC) > 255 || len(d.Runs)%3 != 0 || len(d.Ex)%3 != 0 {
			t.Fatalf("list %d: f %d, %d codes, %d names, %d runs, %d extra", i, d.F, len(d.CC), len(d.Names), len(d.Runs), len(d.Ex))
		}
		dots, end := map[int]int{}, 0
		for r := 0; r < len(d.Runs); r += 3 {
			if d.Runs[r] < 0 || d.Runs[r+1] < 1 || d.Runs[r+2] >= len(d.CC) {
				t.Fatalf("list %d, run %d: %v", i, r, d.Runs[r:r+3])
			}
			end += d.Runs[r] + d.Runs[r+1]
			dots[d.Runs[r+2]] += d.Runs[r+1]
		}
		if end > 10*f*f+2 {
			t.Errorf("list %d runs past the end of the grid", i)
		}
		for k := 0; k < len(d.Ex); k += 3 {
			dots[int(d.Ex[k+2])]++
		}
		seen := map[string]bool{}
		for c, cc := range d.CC {
			if len(cc) != 2 || cc != strings.ToUpper(cc) || seen[cc] || d.Names[c] == "" {
				t.Errorf("list %d: bad or repeated code %q (%s)", i, cc, d.Names[c])
			}
			seen[cc] = true
			if dots[c] == 0 {
				t.Errorf("list %d: %s has no dot", i, cc)
			}
		}
	}
}

func TestGlobeRoutes(t *testing.T) {
	b := testBrain(t)
	b.cfg.DashUser, b.cfg.DashPass = "admin", "secret"
	get := func(path string, auth bool) int {
		r := httptest.NewRequest("GET", path, nil)
		if auth {
			r.SetBasicAuth("admin", "secret")
		}
		w := httptest.NewRecorder()
		b.routes().ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		path   string
		auth   bool
		public bool
		want   int
	}{
		{"/globe/0.json", true, false, 200}, {"/globe/3.json", true, false, 200}, {"/globe/0.json", false, false, 401},
		{"/globe/4.json", true, false, 404}, {"/globe/x/0.json", true, false, 404}, {"/globe/", true, false, 404},
		{"/public/globe/0.json", false, true, 200}, {"/public/globe/9.json", false, true, 404}, {"/public/globe/0.json", false, false, 404},
	} {
		b.cfg.Public = c.public
		if got := get(c.path, c.auth); got != c.want {
			t.Errorf("%s (auth %v, public %v): %d, want %d", c.path, c.auth, c.public, got, c.want)
		}
	}
}
