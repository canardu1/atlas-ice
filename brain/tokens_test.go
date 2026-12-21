package main

import (
	"regexp"
	"strings"
	"testing"
)

var reTokens = regexp.MustCompile(`(?s)/\* tokens: .*?/\* end tokens \*/`)

// The two pages are embedded on their own, so each carries the design tokens.
// They must be the same block, or the pages drift apart again.
func TestPagesShareTheSameTokens(t *testing.T) {
	a, b := reTokens.FindString(string(indexHTML)), reTokens.FindString(string(chartsHTML))
	if a == "" || b == "" {
		t.Fatal("a page has no token block")
	}
	if a != b {
		t.Fatal("index.html and charts.html have different tokens: copy the block from one to the other")
	}
}

// A misspelled variable fails silently in the browser.
func TestPagesUseOnlyKnownVariables(t *testing.T) {
	set := regexp.MustCompile(`--([\w-]+)\s*:`)
	use := regexp.MustCompile(`var\(--([\w-]+)`)
	for name, page := range map[string]string{"index.html": string(indexHTML), "charts.html": string(chartsHTML)} {
		known := map[string]bool{"i": true} // set by the reveal script
		for _, m := range set.FindAllStringSubmatch(page, -1) {
			known[m[1]] = true
		}
		for _, m := range use.FindAllStringSubmatch(page, -1) {
			if !known[m[1]] {
				t.Errorf("%s uses var(--%s), which is never set", name, m[1])
			}
		}
		if strings.Contains(page, "var(--cy)") {
			t.Errorf("%s still uses --cy: it is --accent now", name)
		}
	}
}
