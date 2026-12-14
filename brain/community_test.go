package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The startup stream carries the whole community blocklist again: it replaces the
// count kept from the last run, it never adds to it.
func TestCommunityCountIsResetOnStartup(t *testing.T) {
	var items []string
	for i := 0; i < 5; i++ {
		items = append(items, fmt.Sprintf(`{"value":"203.0.113.%d","scope":"Ip","origin":"CAPI","scenario":"ssh-bf"}`, i))
	}
	items = append(items, `{"value":"198.51.100.9","scope":"Ip","origin":"lists","scenario":"list"}`)
	body := `{"new":[` + strings.Join(items, ",") + `],"deleted":null}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()

	b := testBrain(t)
	b.cfg.CSURL, b.cfg.CSBouncerKey = srv.URL, "test"
	b.S.Community = 6 // kept in state.json from the run before the restart
	b.pollDecisions()
	if b.S.Community != 6 {
		t.Fatalf("community after restart = %d, want 6", b.S.Community)
	}
}
