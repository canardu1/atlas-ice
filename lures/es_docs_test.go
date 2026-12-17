package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type esHit struct {
	Index  string         `json:"_index"`
	Type   string         `json:"_type"`
	ID     string         `json:"_id"`
	Score  float64        `json:"_score"`
	Source map[string]any `json:"_source"`
}

type esSearchResp struct {
	ScrollID string                                  `json:"_scroll_id"`
	Shards   struct{ Total, Successful, Failed int } `json:"_shards"`
	Hits     struct {
		Total struct {
			Value    int
			Relation string
		}
		Hits []esHit
	}
}

func esBody(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.7:4444"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	elastic(rec, req)
	return rec
}

func esSearch(t *testing.T, method, path, body string) esSearchResp {
	t.Helper()
	rec := esBody(t, method, path, body)
	if rec.Code != 200 {
		t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
	}
	var r esSearchResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return r
}

// A search returns documents, like a real ES: an empty page under a total of
// 48,211 says at once that there is nothing behind it.
func TestESSearchReturnsDocuments(t *testing.T) {
	r := esSearch(t, "GET", "/customers/_search", "")
	if len(r.Hits.Hits) != 10 {
		t.Fatalf("%d hits, want the default 10", len(r.Hits.Hits))
	}
	// ES 7 counts exactly only up to 10,000 unless asked
	if r.Hits.Total.Value != 10000 || r.Hits.Total.Relation != "gte" {
		t.Fatalf("total %+v", r.Hits.Total)
	}
	if r.Shards.Total != 1 || r.Shards.Successful != 1 {
		t.Fatalf("shards %+v", r.Shards)
	}
	for _, h := range r.Hits.Hits {
		if h.Index != "customers" || h.Type != "_doc" || len(h.ID) != 20 || h.Score != 1 {
			t.Fatalf("hit %+v", h)
		}
		for _, f := range []string{"company_name", "email", "amount", "created_at"} {
			if _, ok := h.Source[f]; !ok {
				t.Fatalf("hit without %s: %v", f, h.Source)
			}
		}
		// made-up records only: reserved domains, never a real mailbox
		if e := h.Source["email"].(string); !strings.HasSuffix(e, ".example.com") && !strings.HasSuffix(e, ".example.net") && !strings.HasSuffix(e, ".example.org") {
			t.Fatalf("email %q is not on a reserved domain", e)
		}
	}
	if r.Hits.Hits[0].ID == r.Hits.Hits[1].ID {
		t.Fatal("two hits share an id")
	}
	// the same request gives the same documents
	if again := esSearch(t, "GET", "/customers/_search", ""); again.Hits.Hits[3].ID != r.Hits.Hits[3].ID {
		t.Fatal("documents change between requests")
	}
}

func TestESSearchSizeFromAndBody(t *testing.T) {
	ten := esSearch(t, "GET", "/invoices/_search", "")
	page := esSearch(t, "GET", "/invoices/_search?size=3&from=5", "")
	if len(page.Hits.Hits) != 3 || page.Hits.Hits[0].ID != ten.Hits.Hits[5].ID {
		t.Fatalf("size/from page: %+v", page.Hits.Hits)
	}
	// dump tools POST the query: that is a read, not a write
	post := esSearch(t, "POST", "/payments/_search", `{"size":2,"query":{"match_all":{}}}`)
	if len(post.Hits.Hits) != 2 || post.Hits.Hits[0].Index != "payments" {
		t.Fatalf("POST search: %+v", post.Hits.Hits)
	}
	all := esSearch(t, "GET", "/_search?size=1", "")
	if len(all.Hits.Hits) != 1 || all.Shards.Total != 3 {
		t.Fatalf("search on all indices: %+v", all)
	}
	exact := esSearch(t, "GET", "/payments/_search?track_total_hits=true&size=0", "")
	if exact.Hits.Total.Value != 91233 || exact.Hits.Total.Relation != "eq" || len(exact.Hits.Hits) != 0 {
		t.Fatalf("exact total: %+v", exact.Hits.Total)
	}
	rec := esBody(t, "GET", "/customers/_search?from=9995&size=10", "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "Result window is too large, from + size must be less than or equal to: [10000] but was [10005]") {
		t.Fatalf("result window: %d %s", rec.Code, rec.Body.String())
	}
}

// elasticdump and friends page with scroll: every page is new documents.
func TestESScroll(t *testing.T) {
	first := esSearch(t, "GET", "/customers/_search?scroll=1m&size=500", "")
	if first.ScrollID == "" || len(first.Hits.Hits) != 500 {
		t.Fatalf("first page: %q %d", first.ScrollID, len(first.Hits.Hits))
	}
	next := esSearch(t, "POST", "/_search/scroll", `{"scroll":"1m","scroll_id":"`+first.ScrollID+`"}`)
	if len(next.Hits.Hits) != 500 || next.Hits.Hits[0].ID == first.Hits.Hits[0].ID {
		t.Fatalf("second page: %d", len(next.Hits.Hits))
	}
	page2 := esSearch(t, "GET", "/customers/_search?size=1&from=500", "")
	if next.Hits.Hits[0].ID != page2.Hits.Hits[0].ID {
		t.Fatal("scroll page 2 does not continue page 1")
	}
	// the last page is short and the one after it empty
	last := esSearch(t, "GET", "/customers/_search?scroll=1m&size=10000", "")
	for i := 0; i < 4; i++ {
		last = esSearch(t, "GET", "/_search/scroll?scroll=1m&scroll_id="+last.ScrollID, "")
	}
	if len(last.Hits.Hits) != 8211 {
		t.Fatalf("last page has %d docs, want 8211", len(last.Hits.Hits))
	}
	end := esSearch(t, "GET", "/_search/scroll?scroll_id="+last.ScrollID, "")
	if len(end.Hits.Hits) != 0 {
		t.Fatalf("after the end: %d", len(end.Hits.Hits))
	}
	if rec := esBody(t, "POST", "/_search/scroll", `{"scroll_id":"bogus"}`); rec.Code != 400 && rec.Code != 404 {
		t.Fatalf("bad scroll id: %d", rec.Code)
	}
}

func TestESCountAndDoc(t *testing.T) {
	var c struct{ Count int }
	json.Unmarshal(esBody(t, "GET", "/_count", "").Body.Bytes(), &c)
	if c.Count != 48211+210430+91233 {
		t.Fatalf("_count = %d", c.Count)
	}
	json.Unmarshal(esBody(t, "GET", "/customers/_count", "").Body.Bytes(), &c)
	if c.Count != 48211 {
		t.Fatalf("customers/_count = %d", c.Count)
	}
	h := esSearch(t, "GET", "/invoices/_search?size=1&from=42", "").Hits.Hits[0]
	rec := esBody(t, "GET", "/invoices/_doc/"+h.ID, "")
	var d struct {
		Found  bool
		ID     string         `json:"_id"`
		Source map[string]any `json:"_source"`
	}
	json.Unmarshal(rec.Body.Bytes(), &d)
	if rec.Code != 200 || !d.Found || d.ID != h.ID || d.Source["email"] != h.Source["email"] {
		t.Fatalf("get doc: %d %s", rec.Code, rec.Body.String())
	}
	rec = esBody(t, "GET", "/invoices/_doc/nope", "")
	if rec.Code != 404 || rec.Body.String() != `{"_index":"invoices","_type":"_doc","_id":"nope","found":false}` {
		t.Fatalf("missing doc: %d %s", rec.Code, rec.Body.String())
	}
}

func TestESStats(t *testing.T) {
	var s struct {
		All struct {
			Primaries struct {
				Docs struct{ Count int }
			}
		} `json:"_all"`
		Indices map[string]any
	}
	rec := esBody(t, "GET", "/_stats", "")
	json.Unmarshal(rec.Body.Bytes(), &s)
	if rec.Code != 200 || s.All.Primaries.Docs.Count != 349874 || len(s.Indices) != 3 {
		t.Fatalf("_stats: %d %s", rec.Code, rec.Body.String())
	}
	s.Indices = nil
	json.Unmarshal(esBody(t, "GET", "/customers/_stats", "").Body.Bytes(), &s)
	if len(s.Indices) != 1 || s.Indices["customers"] == nil {
		t.Fatalf("customers/_stats: %v", s.Indices)
	}
	if rec := esBody(t, "GET", "/_stats/indices", ""); rec.Code != 200 {
		t.Fatalf("_stats/indices: %d", rec.Code)
	}
	var cs struct {
		Status  string
		Indices struct {
			Count int
			Docs  struct{ Count int }
		}
		Nodes struct{ Versions []string }
	}
	rec = esBody(t, "GET", "/_cluster/stats", "")
	json.Unmarshal(rec.Body.Bytes(), &cs)
	if rec.Code != 200 || cs.Status != "yellow" || cs.Indices.Count != 3 || cs.Indices.Docs.Count != 349874 || len(cs.Nodes.Versions) != 1 || cs.Nodes.Versions[0] != "7.10.2" {
		t.Fatalf("_cluster/stats: %d %s", rec.Code, rec.Body.String())
	}
}

// A page of documents handed out is logged as a dump, with how many.
func TestESDumpIsLogged(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "l.log"))
	if err != nil {
		t.Fatal(err)
	}
	old := L.f
	L.f = f
	defer func() { L.f = old }()
	esSearch(t, "POST", "/customers/_search?size=50", "")
	esSearch(t, "GET", "/customers/_search?size=0", "")
	raw, _ := os.ReadFile(f.Name())
	if !strings.Contains(string(raw), `"action":"dump","detail":"customers 50"`) {
		t.Fatalf("log:\n%s", raw)
	}
	if strings.Count(string(raw), `"action":"dump"`) != 1 {
		t.Fatalf("a search with no documents is no dump:\n%s", raw)
	}
}
