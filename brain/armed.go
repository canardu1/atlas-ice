package main

import (
	"os"
	"strings"
)

// luresEnv reads LURES. The installer writes an empty LURES when no decoy is
// wanted, so empty means "none"; only a missing LURES (a dev run) stays "".
func luresEnv() string {
	v, ok := os.LookupEnv("LURES")
	if !ok {
		return ""
	}
	if v = strings.TrimSpace(v); v == "" {
		return "none"
	}
	return v
}

// armedTraps lists the dashboard tiles whose trap really runs on this server,
// so the page can tell a silent trap from one that was never started. nil
// means unknown (no LURES in the environment): the page then shows every tile.
func armedTraps(c config) []string {
	if c.Lures == "" {
		return nil
	}
	out := []string{"ssh", "aiop", "wallet", "sessions", "cloudkeys", "aikeyfiles", "gittokens", "envcfg", "sshkeys", "custdata"} // the shell and its bait files are always there
	for _, l := range strings.Split(strings.ToLower(c.Lures), ",") {
		switch l = strings.TrimSpace(l); l {
		case "", "none":
		case "agentbait": // the AI baits live on the same web paths
			out = append(out, l, "gateway", "canary", "burner")
		default:
			out = append(out, l)
		}
	}
	if flagOn(c.Galah) {
		out = append(out, "galah")
	}
	if flagOn(c.GoPot) {
		out = append(out, "gopot")
	}
	return out
}

// flagOn reads GALAH and GOPOT: true/false since v1.14.0, a binary path before.
func flagOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "false", "no", "off", "0":
		return false
	}
	return true
}
