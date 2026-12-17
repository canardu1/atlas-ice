package main

// Documents, searches, scrolls and stats of the fake Elasticsearch.
//
// A real cluster answers a search with documents: a decoy that says
// "48,211 hits" and returns none is empty, and a dump tool moves on. Here
// every document is derived from its index and position, so the same request
// always gets the same records, any page of the 349,874 can be read, and
// nothing is stored. Every record is made up: company names from word lists,
// mail addresses on the reserved example.com/.net/.org domains.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	esWindow   = 10000 // index.max_result_window
	esIDChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	esScrollPf = "queryThenFetch|"
)

var (
	esSeedOnce sync.Once
	esSeedVal  string
)

// esSeed makes the documents differ from one install to the next.
func esSeed() string {
	esSeedOnce.Do(func() { esSeedVal = baitChars("es-docs", alnum, 16) })
	return esSeedVal
}

var (
	esTrades   = []string{"Ottica", "Ferramenta", "Studio", "Panificio", "Officina", "Autoricambi", "Farmacia", "Edilizia", "Trasporti", "Elettroforniture", "Immobiliare", "Tipografia", "Caseificio", "Cantina", "Termoidraulica", "Arredamenti", "Lavanderia", "Carrozzeria"}
	esSurnames = []string{"Rossi", "Bianchi", "Colombo", "Ferrari", "Brambilla", "Galli", "Fontana", "Conti", "Bassi", "Moretti", "Barbieri", "Lombardi", "Pellegrini", "Sala", "Riva", "Cattaneo", "Villa", "Testa", "Mariani", "Rinaldi", "Longhi", "Marchetti"}
	esForms    = []string{"srl", "snc", "sas", "srls", "& C. snc", "spa"}
	esMailbox  = []string{"info", "amministrazione", "fatture", "contabilita", "ufficio", "ordini"}
	esTLDs     = []string{"example.com", "example.net", "example.org"}
	esEpoch    = time.Date(2021, 1, 25, 8, 0, 0, 0, time.UTC) // the indices' creation_date
	esSpan     = time.Date(2026, 11, 30, 18, 0, 0, 0, time.UTC).Sub(esEpoch)
)

// esDocID is a 20-character id like ES's own: 16 derived characters, then
// the position in 4 characters, so a GET by id finds its document again.
func esDocID(ix string, n int) string {
	sum := sha256.Sum256([]byte(esSeed() + "|id|" + ix + "|" + strconv.Itoa(n)))
	b := make([]byte, 20)
	for i := 0; i < 16; i++ {
		b[i] = esIDChars[int(sum[i])%64]
	}
	for i := 19; i >= 16; i-- {
		b[i] = esIDChars[n%64]
		n /= 64
	}
	return string(b)
}

// esDocAt reads the position back from an id, if the id is one of ours.
func esDocAt(ix, id string) (int, bool) {
	if len(id) != 20 {
		return 0, false
	}
	n := 0
	for _, c := range id[16:] {
		i := strings.IndexRune(esIDChars, c)
		if i < 0 {
			return 0, false
		}
		n = n*64 + i
	}
	if n >= esDocs[ix] || esDocID(ix, n) != id {
		return 0, false
	}
	return n, true
}

// esSource is the _source of document n of index ix.
func esSource(ix string, n int) map[string]any {
	sum := sha256.Sum256([]byte(esSeed() + "|doc|" + ix + "|" + strconv.Itoa(n)))
	pick := func(i int, l []string) string { return l[int(binary.BigEndian.Uint16(sum[i:]))%len(l)] }
	trade, name := pick(0, esTrades), pick(2, esSurnames)
	slug := strings.ToLower(trade + "-" + name)
	cents := int(binary.BigEndian.Uint32(sum[8:]) % 980000)
	switch ix {
	case "customers": // credit line
		cents = cents/10000*10000 + 100000
	case "payments":
		cents = cents/2 + 1500
	}
	// documents get newer with their position, as they were indexed
	at := esEpoch.Add(time.Duration(float64(esSpan) * float64(n) / float64(esDocs[ix])))
	at = at.Add(time.Duration(binary.BigEndian.Uint32(sum[12:])%7200) * time.Second)
	return map[string]any{
		"created_at":   at.Format(time.RFC3339),
		"company_name": trade + " " + name + " " + pick(4, esForms),
		"email":        pick(6, esMailbox) + "@" + slug + "." + pick(10, esTLDs),
		"amount":       math.Round(float64(cents)) / 100,
	}
}

type esHitOut struct {
	Index  string         `json:"_index"`
	Type   string         `json:"_type"`
	ID     string         `json:"_id"`
	Score  float64        `json:"_score"`
	Source map[string]any `json:"_source"`
}

type esShards struct {
	Total      int `json:"total"`
	Successful int `json:"successful"`
	Skipped    int `json:"skipped"`
	Failed     int `json:"failed"`
}

// esSearchOut keeps ES's key order: _scroll_id, took, timed_out, _shards, hits.
type esSearchOut struct {
	ScrollID string   `json:"_scroll_id,omitempty"`
	Took     int      `json:"took"`
	TimedOut bool     `json:"timed_out"`
	Shards   esShards `json:"_shards"`
	Hits     struct {
		Total struct {
			Value    int    `json:"value"`
			Relation string `json:"relation"`
		} `json:"total"`
		MaxScore *float64   `json:"max_score"`
		Hits     []esHitOut `json:"hits"`
	} `json:"hits"`
}

// esParams reads size, from, scroll and track_total_hits from the query
// string and from a JSON body, the body winning as in ES.
type esParams struct {
	size, from int
	scroll     bool
	exact      bool
}

func esReadParams(r *http.Request, body string) (esParams, error) {
	q := r.URL.Query()
	p := esParams{size: 10}
	num := func(k string, dst *int) error {
		if v := q.Get(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return fmt.Errorf("Failed to parse int parameter [%s] with value [%s]", k, v)
			}
			*dst = n
		}
		return nil
	}
	if err := num("size", &p.size); err != nil {
		return p, err
	}
	if err := num("from", &p.from); err != nil {
		return p, err
	}
	p.scroll = q.Get("scroll") != ""
	p.exact = q.Get("track_total_hits") == "true"
	if strings.TrimSpace(body) != "" {
		var b struct {
			Size           *int `json:"size"`
			From           *int `json:"from"`
			TrackTotalHits any  `json:"track_total_hits"`
		}
		if json.Unmarshal([]byte(body), &b) == nil {
			if b.Size != nil && *b.Size >= 0 {
				p.size = *b.Size
			}
			if b.From != nil && *b.From >= 0 {
				p.from = *b.From
			}
			if v, ok := b.TrackTotalHits.(bool); ok {
				p.exact = v
			}
		}
	}
	return p, nil
}

// esPage builds the hits from position from on, across the indices in order.
func esPage(names []string, from, size int) []esHitOut {
	hits := []esHitOut{}
	pos := from
	for _, ix := range names {
		n := esDocs[ix]
		if pos >= n {
			pos -= n
			continue
		}
		for ; pos < n && len(hits) < size; pos++ {
			hits = append(hits, esHitOut{ix, "_doc", esDocID(ix, pos), 1, esSource(ix, pos)})
		}
		pos = 0
		if len(hits) == size {
			break
		}
	}
	return hits
}

func esTotal(names []string) int {
	t := 0
	for _, ix := range names {
		t += esDocs[ix]
	}
	return t
}

func esScrollID(list string, pos, size int) string {
	return base64.StdEncoding.EncodeToString([]byte(esScrollPf + list + "|" + strconv.Itoa(pos) + "|" + strconv.Itoa(size)))
}

func esParseScrollID(id string) (list string, pos, size int, ok bool) {
	raw, err := base64.StdEncoding.DecodeString(id)
	if err != nil || !strings.HasPrefix(string(raw), esScrollPf) {
		return "", 0, 0, false
	}
	f := strings.Split(strings.TrimPrefix(string(raw), esScrollPf), "|")
	if len(f) != 3 {
		return "", 0, 0, false
	}
	pos, e1 := strconv.Atoi(f[1])
	size, e2 := strconv.Atoi(f[2])
	return f[0], pos, size, e1 == nil && e2 == nil && pos >= 0 && size >= 0
}

func esIllegal(reason string) (int, string) {
	e := `{"type":"illegal_argument_exception","reason":` + strconv.Quote(reason) + `}`
	return 400, `{"error":{"root_cause":[` + e + `],` + e[1:len(e)-1] + `},"status":400}`
}

// esSearchReply answers _search on list (a path's index part, "" for all).
// It returns the body and how many documents it handed out.
func esSearchReply(r *http.Request, list, body string) (int, string, int) {
	if list == "" {
		list = "_all"
	}
	names, missing := esResolve(list)
	if missing != "" {
		code, b := esIndexError(missing)
		return code, b, 0
	}
	p, err := esReadParams(r, body)
	if err != nil {
		code, b := esIllegal(err.Error())
		return code, b, 0
	}
	if p.from+p.size > esWindow {
		e := `{"type":"illegal_argument_exception","reason":"Result window is too large, from + size must be less than or equal to: [10000] but was [` + strconv.Itoa(p.from+p.size) + `]. See the scroll api for a more efficient way to request large data sets. This limit can be set by changing the [index.max_result_window] index level setting."}`
		return 400, `{"error":{"root_cause":[` + e + `],"type":"search_phase_execution_exception","reason":"all shards failed","phase":"query","grouped":true,"failed_shards":[{"shard":0,"index":"` + names[0] + `","node":"Qh3vX8sLTzK1fN0aYw2bDg","reason":` + e + `}],"caused_by":` + e + `},"status":400}`, 0
	}
	out := esResult(names, p.from, p.size, p.exact)
	if p.scroll {
		out.ScrollID = esScrollID(list, p.from+len(out.Hits.Hits), p.size)
	}
	j, _ := json.Marshal(out)
	return 200, string(j), len(out.Hits.Hits)
}

func esResult(names []string, from, size int, exact bool) esSearchOut {
	var out esSearchOut
	out.Took = 2 + size/400
	out.Shards = esShards{Total: len(names), Successful: len(names)}
	total := esTotal(names)
	out.Hits.Total.Value, out.Hits.Total.Relation = total, "eq"
	if !exact && total > esWindow {
		out.Hits.Total.Value, out.Hits.Total.Relation = esWindow, "gte"
	}
	out.Hits.Hits = esPage(names, from, size)
	if len(out.Hits.Hits) > 0 {
		one := 1.0
		out.Hits.MaxScore = &one
	}
	return out
}

// esScrollReply answers /_search/scroll: the next page of a scroll.
func esScrollReply(r *http.Request, body string) (int, string, string, int) {
	id := r.URL.Query().Get("scroll_id")
	if id == "" {
		if rest := strings.TrimPrefix(strings.Trim(r.URL.Path, "/"), "_search/scroll"); rest != "" {
			id = strings.Trim(rest, "/")
		}
	}
	if b := strings.TrimSpace(body); id == "" && b != "" {
		var v struct {
			ScrollID string `json:"scroll_id"`
		}
		if json.Unmarshal([]byte(b), &v) == nil {
			id = v.ScrollID
		} else {
			id = b // the id alone is a valid body too
		}
	}
	list, pos, size, ok := esParseScrollID(id)
	names, missing := esResolve(list)
	if !ok || missing != "" {
		code, b := esIllegal("Cannot parse scroll id")
		return code, b, list, 0
	}
	out := esResult(names, pos, size, false)
	out.ScrollID = esScrollID(list, pos+len(out.Hits.Hits), size)
	j, _ := json.Marshal(out)
	return 200, string(j), list, len(out.Hits.Hits)
}

// esCountReply answers _count.
func esCountReply(list string) (int, string) {
	if list == "" {
		list = "_all"
	}
	names, missing := esResolve(list)
	if missing != "" {
		return esIndexError(missing)
	}
	j, _ := json.Marshal(struct {
		Count  int      `json:"count"`
		Shards esShards `json:"_shards"`
	}{esTotal(names), esShards{Total: len(names), Successful: len(names)}})
	return 200, string(j)
}

// esGetDoc answers GET /<index>/_doc/<id>.
func esGetDoc(ix, id string) (int, string) {
	if _, missing := esResolve(ix); missing != "" || strings.ContainsAny(ix, ",*") {
		return esIndexError(ix)
	}
	n, ok := esDocAt(ix, id)
	if !ok {
		j, _ := json.Marshal(struct {
			Index string `json:"_index"`
			Type  string `json:"_type"`
			ID    string `json:"_id"`
			Found bool   `json:"found"`
		}{ix, "_doc", id, false})
		return 404, string(j)
	}
	j, _ := json.Marshal(struct {
		Index   string         `json:"_index"`
		Type    string         `json:"_type"`
		ID      string         `json:"_id"`
		Version int            `json:"_version"`
		SeqNo   int            `json:"_seq_no"`
		Term    int            `json:"_primary_term"`
		Found   bool           `json:"found"`
		Source  map[string]any `json:"_source"`
	}{ix, "_doc", id, 1, n, 1, true, esSource(ix, n)})
	return 200, string(j)
}

// esBytes reads "15.6mb" as bytes.
func esBytes(s string) int64 {
	v, _ := strconv.ParseFloat(strings.TrimSuffix(s, "mb"), 64)
	return int64(v * 1024 * 1024)
}

type esDocsStore struct {
	Docs struct {
		Count   int `json:"count"`
		Deleted int `json:"deleted"`
	} `json:"docs"`
	Store struct {
		Size     int64 `json:"size_in_bytes"`
		Reserved int64 `json:"reserved_in_bytes"`
	} `json:"store"`
}

func esStore(names []string) esDocsStore {
	var s esDocsStore
	for _, ix := range names {
		s.Docs.Count += esDocs[ix]
		s.Store.Size += esBytes(esPriStore[ix])
	}
	return s
}

// esStatsReply answers [/<indices>]/_stats[/<metrics>]: the docs and store
// figures of _cat/indices. The replicas are unassigned, so total = primaries.
func esStatsReply(list string) (int, string) {
	if list == "" {
		list = "_all"
	}
	names, missing := esResolve(list)
	if missing != "" {
		return esIndexError(missing)
	}
	type part struct {
		UUID      string      `json:"uuid,omitempty"`
		Primaries esDocsStore `json:"primaries"`
		Total     esDocsStore `json:"total"`
	}
	all := esStore(names)
	idx := map[string]part{}
	for _, ix := range names {
		one := esStore([]string{ix})
		idx[ix] = part{baitChars("es-"+ix, alnum, 22), one, one}
	}
	j, _ := json.Marshal(struct {
		Shards struct {
			Total      int `json:"total"`
			Successful int `json:"successful"`
			Failed     int `json:"failed"`
		} `json:"_shards"`
		All     part            `json:"_all"`
		Indices map[string]part `json:"indices"`
	}{struct {
		Total      int `json:"total"`
		Successful int `json:"successful"`
		Failed     int `json:"failed"`
	}{2 * len(names), len(names), 0}, part{"", all, all}, idx})
	return 200, string(j)
}

// esClusterStats answers /_cluster/stats for the one-node cluster.
func esClusterStats() string {
	s := esStore(esIndices)
	n := len(esIndices)
	out := map[string]any{
		"_nodes":       map[string]int{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "office-cluster",
		"cluster_uuid": "pW3q8Hk2TSq1bV9mZx7a1A",
		"timestamp":    esNow().UnixMilli(),
		"status":       "yellow",
		"indices": map[string]any{
			"count":  n,
			"shards": map[string]any{"total": n, "primaries": n, "replication": 0.0},
			"docs":   s.Docs,
			"store":  s.Store,
		},
		"nodes": map[string]any{
			"count":    map[string]int{"total": 1, "coordinating_only": 0, "data": 1, "ingest": 1, "master": 1, "ml": 1, "remote_cluster_client": 1, "transform": 1, "voting_only": 0},
			"versions": []string{"7.10.2"},
			"os": map[string]any{"available_processors": MachineNCPU, "allocated_processors": MachineNCPU,
				"names":        []map[string]any{{"name": "Linux", "count": 1}},
				"pretty_names": []map[string]any{{"pretty_name": MachineOS, "count": 1}},
				"mem":          map[string]any{"total_in_bytes": int64(MachineMemKB) * 1024}},
			"jvm": map[string]any{
				"versions": []map[string]any{{"version": "15.0.1", "vm_name": "OpenJDK 64-Bit Server VM", "vm_version": "15.0.1+9", "vm_vendor": "AdoptOpenJDK", "bundled_jdk": true, "using_bundled_jdk": true, "count": 1}},
				"mem":      map[string]any{"heap_max_in_bytes": int64(31) << 30}},
		},
	}
	j, _ := json.Marshal(out)
	return string(j)
}

// esDataRoute answers the reads that hand out data or figures: searches,
// scrolls, counts, single documents and stats. ok is false for any other path.
func esDataRoute(w http.ResponseWriter, r *http.Request, ip string) bool {
	p := r.URL.Path
	seg := strings.Split(strings.Trim(p, "/"), "/")
	last := seg[len(seg)-1]
	reply := func(code int, body string) {
		w.WriteHeader(code)
		w.Write([]byte(body))
	}
	list := ""
	if len(seg) > 1 {
		list = seg[0]
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodPost || r.Method == http.MethodHead
	switch {
	case len(seg) >= 2 && seg[0] == "_search" && seg[1] == "scroll":
		if r.Method == http.MethodDelete {
			L.put("es", ip, "query", "DELETE "+p)
			reply(200, `{"succeeded":true,"num_freed":1}`)
			return true
		}
		code, body, lst, n := esScrollReply(r, readBody(r))
		if n > 0 {
			L.put("es", ip, "dump", lst+" "+strconv.Itoa(n)+" scroll")
		} else {
			L.put("es", ip, "query", r.Method+" "+p)
		}
		reply(code, body)
	case read && len(seg) <= 2 && last == "_search":
		code, body, n := esSearchReply(r, list, readBody(r))
		if n > 0 {
			L.put("es", ip, "dump", strings.ReplaceAll(firstNonEmpty(list, "_all"), " ", "")+" "+strconv.Itoa(n))
		} else {
			L.put("es", ip, "query", r.Method+" "+p)
		}
		reply(code, body)
	case read && len(seg) <= 2 && last == "_count":
		L.put("es", ip, "query", r.Method+" "+p)
		reply(esCountReply(list))
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(seg) == 3 && seg[1] == "_doc":
		L.put("es", ip, "query", r.Method+" "+p)
		code, body := esGetDoc(seg[0], seg[2])
		if code == 200 {
			L.put("es", ip, "dump", seg[0]+" 1")
		}
		reply(code, body)
	case r.Method == http.MethodGet && p == "/_cluster/stats" || strings.HasPrefix(p, "/_cluster/stats/"):
		L.put("es", ip, "query", r.Method+" "+p)
		reply(200, esClusterStats())
	case r.Method == http.MethodGet && seg[0] == "_stats":
		L.put("es", ip, "query", r.Method+" "+p)
		reply(esStatsReply(""))
	case r.Method == http.MethodGet && len(seg) >= 2 && seg[1] == "_stats":
		L.put("es", ip, "query", r.Method+" "+p)
		reply(esStatsReply(seg[0]))
	default:
		return false
	}
	return true
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
