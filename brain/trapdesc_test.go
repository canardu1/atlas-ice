package main

import (
	"regexp"
	"strings"
	"testing"
)

// Every trap tile on the dashboard carries a description of what it pretends
// to be and what it collects: a tile without one shows an empty line.
func TestEveryTrapTileHasDescription(t *testing.T) {
	page := string(indexHTML)
	start := strings.Index(page, "const DECOY=[")
	end := strings.Index(page, "const ROBOT=")
	if start < 0 || end < start {
		t.Fatal("trap tile lists not found")
	}
	ids := regexp.MustCompile(`(?m)^\s*\['([a-z0-9]+)',`).FindAllStringSubmatch(page[start:end], -1)
	if len(ids) < 30 {
		t.Fatalf("found only %d tiles", len(ids))
	}
	ds := strings.Index(page, "const TRAPDESC={")
	if ds < 0 {
		t.Fatal("TRAPDESC not found")
	}
	block := page[ds : ds+strings.Index(page[ds:], "};")]
	for _, m := range ids {
		re := regexp.MustCompile(`(?m)^\s*` + m[1] + `:\['[^']{20,}','[^']{10,}'\]`)
		if !re.MatchString(block) {
			t.Errorf("tile %q has no description", m[1])
		}
	}
}
