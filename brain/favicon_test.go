package main

import (
	"regexp"
	"testing"
)

// Without an icon in the page, browsers ask for /favicon.ico, which the brain
// does not serve: every visit logs a 404 in the console.
func TestDashboardDeclaresItsIcon(t *testing.T) {
	re := regexp.MustCompile(`<link rel="icon" href="data:image/svg\+xml,[^"]+">`)
	if !re.Match(indexHTML) {
		t.Fatal("index.html has no inline icon: browsers will request /favicon.ico and get 404")
	}
}
