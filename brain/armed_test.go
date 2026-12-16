package main

import (
	"slices"
	"testing"
)

func TestArmedTrapsFollowsConfig(t *testing.T) {
	got := armedTraps(config{Lures: "redis,btc,adb,agentbait", Galah: "", GoPot: "/usr/local/bin/go-pot"})
	for _, want := range []string{"ssh", "aiop", "redis", "btc", "adb", "agentbait", "gateway", "canary", "burner", "gopot"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s should be armed, got %v", want, got)
		}
	}
	for _, not := range []string{"smtp", "pop3", "imap", "ftp", "galah", "telnet", "maze", "mcp"} {
		if slices.Contains(got, not) {
			t.Errorf("%s should not be armed, got %v", not, got)
		}
	}
}

func TestArmedTrapsUnknownWhenLuresUnset(t *testing.T) {
	// no LURES in the environment (a dev run): the page cannot tell, so it shows every tile
	if got := armedTraps(config{}); got != nil {
		t.Errorf("want nil, got %v", got)
	}
}

func TestArmedTrapsNone(t *testing.T) {
	got := armedTraps(config{Lures: "none"})
	if !slices.Equal(got, []string{"ssh", "aiop", "wallet", "cloudkeys", "aikeyfiles", "gittokens", "envcfg", "sshkeys", "custdata"}) {
		t.Errorf("want only the shell and its baits, got %v", got)
	}
}
