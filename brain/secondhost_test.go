package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func shellMeta(status, id, cmd string, meta map[string]string) string {
	j, _ := json.Marshal(map[string]any{"event": map[string]any{
		"Protocol": "SSH", "SourceIp": "198.51.100.7", "Status": status, "ID": id,
		"Command": cmd, "CommandOutput": "x", "Metadata": meta,
	}})
	return string(j)
}

func TestSecondHostIsBookedOnce(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 1000
	b.onShell(shellMeta("Start", "s1", "", nil))
	b.onShell(shellMeta("Interaction", "s1", "ssh backup@10.20.0.12", map[string]string{"reached": "nas-01", "at": "backup@nas-01"}))
	b.onShell(shellMeta("Interaction", "s1", "ls", map[string]string{"host": "backup@nas-01", "at": "backup@nas-01"}))
	b.onShell(shellMeta("Interaction", "s1", "id", map[string]string{"host": "<b>@evil", "at": "<b>@evil"}))
	b.onShell(shellMeta("Interaction", "s1", "ssh backup@10.20.0.12 id", map[string]string{"reached": "nas-01"}))
	s := b.sessions["s1"]
	if s.cmds[0].Host != "" || s.cmds[1].Host != "backup@nas-01" || s.cmds[2].Host != "" || s.at != "" {
		t.Fatalf("hosts %+v at %q", s.cmds, s.at)
	}
	if b.game().SecondHosts != 1 || b.game().Unlocked["second_floor"] == "" {
		t.Fatalf("%d, unlocked %v", b.game().SecondHosts, b.game().Unlocked)
	}
	if c := publicCmds(s.cmds); c[1].Host != "backup@nas-01" {
		t.Fatalf("the public prompt lost its host: %+v", c[1])
	}
}

func TestFirewallFactsReachTheDossierOnly(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 1000
	b.onShell(shellMeta("Start", "s1", "", nil))
	b.onShell(shellMeta("Interaction", "s1", "sh fw.sh", map[string]string{"fw_allow": "203.0.113.60 198.51.100.7 nonsense<b>", "fw_locked": "22"}))
	d := b.dossier("198.51.100.7")
	if got := fmt.Sprint(d["fwAllowed"]); got != "[203.0.113.60]" {
		t.Fatalf("authorized %s", got)
	}
	if b.game().Lockouts != 1 || b.game().Unlocked["locked_out"] == "" {
		t.Fatalf("lockouts %d", b.game().Lockouts)
	}
	pub, _ := json.Marshal(map[string]any{"bestiary": b.bestiaryView(true), "live": b.publicLiveView(), "replay": b.publicReplay()})
	if strings.Contains(string(pub), "203.0.113.60") || strings.Contains(string(pub), "fwAllowed") {
		t.Fatalf("an authorized address is on the public page: %s", pub)
	}
}

// Somebody who got onto the second server may go on to 200 commands; anybody
// else is still stopped at BAN_AFTER_CMDS.
func TestBanWaitsOnTheSecondHost(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 30
	b.sessions["s1"] = &session{ip: "198.51.100.7", start: time.Now()}
	b.sessions["s2"] = &session{ip: "198.51.100.8", start: time.Now()}
	if n := b.banAfter("198.51.100.7"); n != 30 {
		t.Fatalf("%d", n)
	}
	b.sessions["s1"].nas = true
	if n := b.banAfter("198.51.100.7"); n != nasBanAfter {
		t.Fatalf("on the second server: %d", n)
	}
	if n := b.banAfter("198.51.100.8"); n != 30 {
		t.Fatalf("another attacker: %d", n)
	}
	b.cfg.BanAfterCmds = 500
	if n := b.banAfter("198.51.100.7"); n != 500 {
		t.Fatalf("a higher setting must win: %d", n)
	}
	b.cfg.BanAfterCmds = 30
	delete(b.sessions, "s1")
	b.directCommand("198.51.100.9", "ssh backup@10.20.0.12 id", "", "ssh", true)
	if n := b.banAfter("198.51.100.9"); n != nasBanAfter {
		t.Fatalf("one-off commands: %d", n)
	}
}
