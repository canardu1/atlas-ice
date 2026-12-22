package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func labPost(h http.Handler, path, body string, atlas bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Authorization", basicPW)
	if atlas {
		r.Header.Set("X-Atlas", "1")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func labAPIBrain(t *testing.T) (*brain, http.Handler) {
	b := newBrain(config{DataDir: t.TempDir(), DashUser: "admin", DashPass: "pw", Public: true})
	labVisitOf(b, labT0, "ssh", "198.51.100.7", labDrop)
	return b, b.routes()
}

func TestLabAPI(t *testing.T) {
	b, h := labAPIBrain(t)
	for _, p := range []string{"/api/lab", "/api/lab/verdict", "/api/lab/strain", "/api/lab/decode", "/api/lab/pair", "/api/lab/trace", "/api/lab/group"} {
		if w := do(h, "GET", p, ""); w.Code != 401 {
			t.Errorf("%s without a password: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/public/lab", "/public/lab.html", "/public/api/lab", "/public/api/lab/decode", "/public/api/lab/trace", "/public/api/lab/pair", "/public/api/lab/group"} {
		if w := do(h, "GET", p, ""); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	w := do(h, "GET", "/api/lab", basicPW)
	if w.Code != 200 || w.Header().Get("cache-control") != "no-store" || strings.Contains(w.Body.String(), "rules") || strings.Contains(w.Body.String(), "shapes") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	id := b.lab.Finds[0].ID
	ok := `{"id":"` + id + `","verdict":"new","name":"Tin Oracle","tags":["other","download","run","mine"]}`
	if w := labPost(h, "/api/lab/verdict", ok, false); w.Code != 405 || len(b.lab.Finds) != 1 {
		t.Fatalf("without the header: %d", w.Code)
	}
	if w := do(h, "GET", "/api/lab/verdict", basicPW); w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
	}
	for _, body := range []string{`{`, `{"id":"` + id + `","verdict":"new"}`, `{"id":"` + id + `","note":"` + strings.Repeat("x", 20000) + `"}`} {
		if w := labPost(h, "/api/lab/verdict", body, true); w.Code != 400 {
			t.Errorf("%.40s: %d", body, w.Code)
		}
	}
	if w := labPost(h, "/api/lab/verdict", strings.Replace(ok, "Tin Oracle", "", 1), true); w.Body.String() != `{"error":"give it a name"}` {
		t.Errorf("what is missing, in plain words: %s", w.Body)
	}
	w = labPost(h, "/api/lab/verdict", ok, true)
	var got struct {
		Strain labStrain
		Rules  []string
	}
	if json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || got.Strain.Name != "Tin Oracle" || len(got.Rules) != 4 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := labPost(h, "/api/lab/verdict", strings.Replace(ok, "Tin Oracle", "Other", 1), true); w.Code != 409 || b.lab.Strains[0].Name != "Tin Oracle" || len(b.lab.Strains) != 1 {
		t.Fatalf("a second tab: %d", w.Code)
	}
	if w := labPost(h, "/api/lab/strain", `{"id":"`+got.Strain.ID+`","name":"Tin Oracle II","note":"n"}`, true); w.Code != 200 || b.lab.Strains[0].Name != "Tin Oracle II" {
		t.Fatalf("edit: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"/public/api/state"} {
		if w := do(h, "GET", p, ""); w.Code != 200 || strings.Contains(w.Body.String(), "Tin Oracle") {
			t.Errorf("%s: %d, or it names a strain", p, w.Code)
		}
	}
}

func TestLabAPIDiff(t *testing.T) {
	b, h := labAPIBrain(t)
	b.labVerdict(b.lab.Finds[0].ID, "new", []string{"other", "download", "run", "mine"}, "Tin Oracle", "", "")
	labVisitOf(b, labT0, "ssh", "198.51.100.8", strings.Replace(labDrop, "cd /tmp", "cd /var", 1))
	var got struct {
		Finds []struct {
			NearName string
			Diff     []labLine
		}
	}
	json.Unmarshal(do(h, "GET", "/api/lab", basicPW).Body.Bytes(), &got)
	if len(got.Finds) != 1 || got.Finds[0].NearName != "Tin Oracle" {
		t.Fatalf("%+v", got)
	}
	var ops []string
	for _, l := range got.Finds[0].Diff {
		ops = append(ops, l.Op+" "+l.Text)
	}
	if strings.Join(ops[:2], "|") != "del cd /tmp|add cd /var" || len(ops) != 5 || !strings.HasPrefix(ops[2], "same wget") {
		t.Fatalf("%q", ops)
	}
}

// Comparing 200 long variants takes over a second with the lock held: once is enough.
func TestLabComparesOnce(t *testing.T) {
	b, st := labStudied(t)
	f := &labFind{ID: "x", Kind: "variant", Near: st.ID, Trap: "ssh", IP: "198.51.100.8", T: "2026-12-22T10:00:00Z", Steps: []string{"cd /tmp"}, Shapes: []string{"cd /tmp"}}
	b.lab.Finds = []*labFind{f}
	first := b.labCompare(f, st)
	if again := b.labCompare(f, st); len(first) != 4 || &again[0] != &first[0] {
		t.Fatal("the same comparison was made twice")
	}
	other := &labFind{ID: "y", Kind: "variant", Near: st.ID, Trap: "ssh", IP: "198.51.100.9", T: "2026-12-22T10:00:00Z", Steps: []string{"cd /tmp"}, Shapes: []string{"cd /tmp"}}
	b.lab.Finds = append(b.lab.Finds, other)
	if _, _, err := b.labVerdict("y", "variant", []string{"other"}, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if d := b.labCompare(f, st); len(d) != 1 || d[0].Op != "same" {
		t.Fatalf("the strain has a new form, the comparison is old: %v", d)
	}
}

func TestLabTraceAPI(t *testing.T) {
	b := labBoard(t, 100, 0, "", "curl c4d91a zz9999", "wget c4d91a", "tftp q")
	b.cfg.DashUser, b.cfg.DashPass, b.cfg.Public = "admin", "pw", true
	h := b.routes()
	for _, p := range []string{"pair", "trace", "group", "decode"} {
		if w := labPost(h, "/api/lab/"+p, `{}`, false); w.Code != 405 {
			t.Errorf("%s without the header: %d", p, w.Code)
		}
	}
	w := labPost(h, "/api/lab/pair", `{"a":"a","b":"b"}`, true)
	if s := w.Body.String(); w.Code != 200 || !strings.Contains(s, `{"t":"c4d91a","frag":true}`) || strings.Contains(s, "others") || strings.Contains(s, "common") || strings.Contains(s, "198.51.100") {
		t.Errorf("a pair gives no hint: %d %s", w.Code, s)
	}
	for body, code := range map[string]int{`{"a":"a","b":"a","frag":"c4d91a"}`: 400, `{"a":"a","b":"gone","frag":"c4d91a"}`: 409, `{"a":"a","b":"b","frag":"zz9999"}`: 200} {
		if w := labPost(h, "/api/lab/trace", body, true); w.Code != code {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if w := labPost(h, "/api/lab/pair", `{"a":"a","b":"gone"}`, true); w.Code != 409 {
		t.Errorf("a closed piece: %d", w.Code)
	}
	if w := labPost(h, "/api/lab/trace", `{"a":"a","b":"b","frag":"c4d91a"}`, true); w.Body.String() != `{"kind":"holds","others":0,"checked":100,"xp":10}` {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := labPost(h, "/api/lab/group", `{"id":"a","name":"Night Kiln"}`, true); w.Code != 200 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if s := do(h, "GET", "/api/lab", basicPW).Body.String(); !strings.Contains(s, `"frag":"c4d91a"`) || !strings.Contains(s, `"ties":[]`) || !strings.Contains(s, "Night Kiln") || strings.Contains(s, "tries") {
		t.Errorf("%s", s)
	}
	if raw, _ := os.ReadFile(b.labFile()); !strings.Contains(string(raw), "Night Kiln") {
		t.Error("not saved at once")
	}
	if s := do(h, "GET", "/public/api/state", "").Body.String(); strings.Contains(s, "Night Kiln") || strings.Contains(s, "c4d91a") {
		t.Error("the public page tells of a link")
	}
}
