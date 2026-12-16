package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// Index listing endpoints a dump script calls right after GET /*: they must
// answer like a real 7.10.2 and agree with what GET /<index> already says.
func TestESAliases(t *testing.T) {
	none := func(ix ...string) string {
		parts := make([]string, len(ix))
		for i, x := range ix {
			parts[i] = `"` + x + `":{"aliases":{}}`
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/_alias", 200, none("customers", "invoices", "payments")},
		{"/_aliases", 200, none("customers", "invoices", "payments")},
		{"/customers/_alias", 200, none("customers")},
		{"/customers,payments/_aliases", 200, none("customers", "payments")},
		{"/_all/_alias", 200, none("customers", "invoices", "payments")},
		{"/_alias/backup", 404, `{"error":"alias [backup] missing","status":404}`},
		{"/nope/_alias", 404, strings.ReplaceAll(`{"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index [X]","resource.type":"index_or_alias","resource.id":"X","index_uuid":"_na_","index":"X"}],"type":"index_not_found_exception","reason":"no such index [X]","resource.type":"index_or_alias","resource.id":"X","index_uuid":"_na_","index":"X"},"status":404}`, "X", "nope")},
	} {
		rec := esDo(t, "GET", c.path)
		if rec.Code != c.code || rec.Body.String() != c.body {
			t.Errorf("%s: got %d %s\nwant %d %s", c.path, rec.Code, rec.Body.String(), c.code, c.body)
		}
	}
}

func TestESMappingsAndSettingsMatchIndexMetadata(t *testing.T) {
	part := func(ix, key string) string {
		var m map[string]map[string]json.RawMessage
		if err := json.Unmarshal(esDo(t, "GET", "/"+ix).Body.Bytes(), &m); err != nil {
			t.Fatalf("GET /%s: %v", ix, err)
		}
		return `"` + ix + `":{"` + key + `":` + string(m[ix][key]) + `}`
	}
	all := func(key string) string {
		return "{" + part("customers", key) + "," + part("invoices", key) + "," + part("payments", key) + "}"
	}
	for _, c := range []struct{ path, body string }{
		{"/_mapping", all("mappings")},
		{"/_mappings", all("mappings")},
		{"/customers/_mapping", "{" + part("customers", "mappings") + "}"},
		{"/_settings", all("settings")},
		{"/payments/_settings", "{" + part("payments", "settings") + "}"},
	} {
		rec := esDo(t, "GET", c.path)
		if rec.Code != 200 || rec.Body.String() != c.body {
			t.Errorf("%s: got %d %s\nwant 200 %s", c.path, rec.Code, rec.Body.String(), c.body)
		}
	}
	if rec := esDo(t, "GET", "/nope/_mapping"); rec.Code != 404 {
		t.Errorf("missing index mapping: %d", rec.Code)
	}
}

func TestESCatAliasesCountShards(t *testing.T) {
	old := esNow
	esNow = func() time.Time { return time.Unix(1765891440, 0) }
	defer func() { esNow = old }()
	text := func(p string) string {
		rec := esDo(t, "GET", p)
		if rec.Code != 200 {
			t.Errorf("%s: code %d", p, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=UTF-8" {
			t.Errorf("%s: content type %q", p, ct)
		}
		return rec.Body.String()
	}
	if b := text("/_cat/aliases"); b != "" {
		t.Errorf("_cat/aliases must be empty, got %q", b)
	}
	if b, want := text("/_cat/aliases?v"), "alias index filter routing.index routing.search is_write_index\n"; b != want {
		t.Errorf("_cat/aliases?v: %q want %q", b, want)
	}
	// 48211 + 210430 + 91233, the docs.count of _cat/indices
	if b, want := text("/_cat/count"), "1765891440 13:24:00 349874\n"; b != want {
		t.Errorf("_cat/count: %q want %q", b, want)
	}
	if b, want := text("/_cat/count/customers"), "1765891440 13:24:00 48211\n"; b != want {
		t.Errorf("_cat/count/customers: %q want %q", b, want)
	}
	ipNode := MachineLANIP + " " + MachineHostname
	want := []string{
		"customers 0 p STARTED     48211 15.6mb " + ipNode,
		"customers 0 r UNASSIGNED",
		"invoices  0 p STARTED    210430 95.2mb " + ipNode,
		"invoices  0 r UNASSIGNED",
		"payments  0 p STARTED     91233 30.0mb " + ipNode,
		"payments  0 r UNASSIGNED",
	}
	got := strings.Split(strings.TrimSuffix(text("/_cat/shards"), "\n"), "\n")
	if len(got) != len(want) {
		t.Fatalf("_cat/shards: %q", got)
	}
	for i := range want {
		if strings.TrimRight(got[i], " ") != want[i] || len(got[i]) != len(got[0]) {
			t.Errorf("_cat/shards line %d: %q want %q (padded to %d)", i, got[i], want[i], len(got[0]))
		}
	}
}

// The dossier shows "queried the fake Elasticsearch (<detail>)" for a query:
// health and the _cat reads must log the exact request, not a vague "probe".
func TestESReadsLogTheExactRequest(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "lures*.log")
	if err != nil {
		t.Fatal(err)
	}
	old := L.f
	L.f = f
	defer func() { L.f = old }()
	paths := []string{"/_cluster/health", "/_cat/health", "/_cat/shards", "/_cat/count", "/_alias"}
	for _, p := range paths {
		esDo(t, "GET", p)
	}
	raw, _ := os.ReadFile(f.Name())
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != len(paths) {
		t.Fatalf("want %d log lines, got %q", len(paths), raw)
	}
	for i, l := range lines {
		var e map[string]string
		json.Unmarshal([]byte(l), &e)
		if e["action"] != "query" || e["detail"] != "GET "+paths[i] {
			t.Errorf("%s logged as %s %q", paths[i], e["action"], e["detail"])
		}
	}
}
