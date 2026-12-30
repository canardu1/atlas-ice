package main

import (
	"regexp"
	"strings"
	"testing"
)

var reTokens = regexp.MustCompile(`(?s)/\* tokens: .*?/\* end tokens \*/`)

// The pages are embedded on their own, so each carries the design tokens.
// They must be the same block, or the pages drift apart again.
func TestPagesShareTheSameTokens(t *testing.T) {
	a := reTokens.FindString(string(indexHTML))
	if a == "" {
		t.Fatal("index.html has no token block")
	}
	for name, page := range map[string][]byte{"charts.html": chartsHTML, "lab.html": labHTML, "machine.html": machineHTML, "perimeter.html": perimeterHTML, "cover.html": coverHTML, "city.html": cityHTML, "braindance.html": braindanceHTML, "icebreaker.html": breakerHTML} {
		if reTokens.FindString(string(page)) != a {
			t.Errorf("%s has different tokens: copy the block from index.html", name)
		}
	}
}

// A misspelled variable fails silently in the browser.
func TestPagesUseOnlyKnownVariables(t *testing.T) {
	set := regexp.MustCompile(`--([\w-]+)\s*:`)
	use := regexp.MustCompile(`var\(--([\w-]+)`)
	for name, page := range map[string]string{"index.html": string(indexHTML), "charts.html": string(chartsHTML), "lab.html": string(labHTML), "machine.html": string(machineHTML), "perimeter.html": string(perimeterHTML), "cover.html": string(coverHTML), "city.html": string(cityHTML), "braindance.html": string(braindanceHTML), "icebreaker.html": string(breakerHTML)} {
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
