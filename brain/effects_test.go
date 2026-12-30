package main

import (
	"regexp"
	"strings"
	"testing"
)

// The effects a player switches on in the main deck follow onto the other decks.
// City and Braindance are full-screen scenes with a look of their own.
func TestDecksShareTheEffects(t *testing.T) {
	index := string(indexHTML)
	for _, re := range []string{`(?s)/\* effects: .*?/\* end effects \*/`, `(?s)// effects: .*?// end effects`} {
		block := regexp.MustCompile(re)
		want := block.FindString(index)
		if want == "" {
			t.Fatalf("index.html has no block matching %s", re)
		}
		for name, page := range map[string][]byte{"charts.html": chartsHTML, "lab.html": labHTML, "machine.html": machineHTML, "perimeter.html": perimeterHTML, "cover.html": coverHTML, "icebreaker.html": breakerHTML} {
			if block.FindString(string(page)) != want {
				t.Errorf("%s has different effects: copy the block from index.html", name)
			}
			if !strings.Contains(string(page), "wearFx(savedFx())") {
				t.Errorf("%s does not switch the saved effects on", name)
			}
		}
	}
	if !strings.Contains(index, "wearFx(list)") {
		t.Error("the main deck must use the same code")
	}
}

// The title bar is painted in the accent colour, so an accent-coloured link needs a
// dark background of its own, also under the pointer.
func TestFullLogLinkStaysReadableOnHover(t *testing.T) {
	rule := regexp.MustCompile(`(?m)^\.flink:hover\{[^}]*\}`).FindString(string(indexHTML))
	if !strings.Contains(rule, "background:color-mix(in srgb,var(--accent) 8%,var(--tile))") {
		t.Errorf("the hover must keep an opaque background: %s", rule)
	}
}
