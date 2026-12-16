package main

import (
	"slices"
	"strings"
	"testing"
)

// Bots that look for a honeypot before doing anything: known honeypot
// install paths and names, and the default homes of Cowrie's fake filesystem.
func TestHoneypotCheckIntent(t *testing.T) {
	for _, c := range []string{
		"for d in /usr/share/cowrie /opt/cowrie /opt/kippo; do [ -d $d ] && echo HP; done",
		"ls -la /home/cowrie",
		"cat /etc/cowrie/cowrie.cfg",
		"ps aux | grep -i honeypot",
		"ls /home/richard",
		"which dionaea sshesame opencanary",
		"find / -name beelzebub.yaml 2>/dev/null",
	} {
		if !slices.Contains(intentsIn(c), "hpcheck") {
			t.Errorf("not a honeypot check: %q", c)
		}
	}
	for _, c := range []string{"uname -a", "cat /etc/passwd", "ls /home", "echo richardson", "honey"} {
		if slices.Contains(intentsIn(c), "hpcheck") {
			t.Errorf("false honeypot check: %q", c)
		}
	}
}

// The session is tagged in the dossier and timeline, and the report counts it.
func TestHoneypotCheckIsTaggedAndCounted(t *testing.T) {
	b := testBrain(t)
	b.bestCommand("198.51.100.4", "for d in /usr/share/cowrie /opt/cowrie /opt/kippo; do test -d $d && echo yes; done", false)
	b.bestCommand("198.51.100.5", "ls /opt/cowrie", false)
	d := b.dossier("198.51.100.4")
	if !slices.Contains(d["intents"].([]string), "Checking for a honeypot") {
		t.Fatalf("dossier intents: %v", d["intents"])
	}
	found := false
	for _, x := range b.S.Profiles["198.51.100.4"].Timeline {
		found = found || strings.Contains(x.Msg, "checked whether it is in a honeypot")
	}
	if !found {
		t.Fatal("no timeline beat")
	}
	sec := section(renderReport(b.wk, nil, Seen{}, nil, testMeta), "What they were after")
	if !strings.Contains(sec, "| Checking for a honeypot | 2 |") {
		t.Fatalf("report:\n%s", sec)
	}
}
