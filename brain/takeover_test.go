package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The take-over bot's strong IOCs: passwords it sets, keys it plants,
// markers it prints — the things that pin two IPs to one operator.

func TestSetPWFromChpasswdPipe(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}}
	p.trackCmd(`echo 'superset:Tr9x-FakePass-1' | chpasswd`)
	if len(p.SetPWD) != 1 || !strings.HasPrefix(p.SetPWD[0], "superset=") {
		t.Fatalf("chpasswd pipe should set a password IOC, got %v", p.SetPWD)
	}
	if len(p.SetPW) != 1 || !strings.HasPrefix(p.SetPW[0], "superset=Tr9x…") {
		t.Fatalf("masked display should keep 4 chars + ellipsis, got %v", p.SetPW)
	}
	found := slices.ContainsFunc(p.Timeline, func(b Beat) bool {
		return strings.Contains(b.Msg, "set a password on superset")
	})
	if !found {
		t.Fatal("a set password should leave a timeline beat")
	}
}

func TestSetPWFromHeredocBody(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}}
	p.trackCmd(`chpasswd <<'__GPW__'`)
	p.trackCmd(`superset:GPW-fake-pass-7`)
	p.trackCmd(`__GPW__`)
	if len(p.SetPWD) != 1 || !strings.HasPrefix(p.SetPWD[0], "superset=") {
		t.Fatalf("heredoc chpasswd should set a password IOC, got %v", p.SetPWD)
	}
	// the bare delimiter line must not leak into cmdlog or IOCs
	for _, c := range p.Cmdlog {
		if c == "superset:GPW-fake-pass-7" {
			t.Fatal("a heredoc body line is not a command")
		}
	}
}

func TestSetPWFromPipedPasswd(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}}
	// non-root flow: current + new + new
	p.trackCmd(`echo -e "old-guess\nNu0va-Fake-1\nNu0va-Fake-1" | passwd | bash`)
	if len(p.SetPWD) != 1 {
		t.Fatalf("piped passwd should yield one IOC, got %v", p.SetPWD)
	}
	// root flow: new + new
	p2 := &Profile{Tags: map[string]bool{}}
	p2.trackCmd(`echo -e "Rt-Fake-9\nRt-Fake-9" | passwd`)
	if len(p2.SetPWD) != 1 || !strings.HasPrefix(p2.SetPWD[0], "root=") {
		t.Fatalf("root piped passwd: %v", p2.SetPWD)
	}
}

func TestSetPWUsermodHash(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}}
	p.trackCmd(`usermod -p '$6$rounds=5000$fakesalt$fakehashvaluefakehashvalue' superset`)
	if len(p.SetPWD) != 1 {
		t.Fatalf("usermod -p should set an IOC, got %v", p.SetPWD)
	}
	// the hash itself is the IOC — no extra masking needed, but it stays
	// out of the family key's readable half
	if !strings.Contains(p.SetPW[0], "$6$") {
		t.Fatalf("hash should be shown as-is, got %v", p.SetPW)
	}
}

func TestMarkerEcho(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}}
	p.trackCmd(`echo __RP_A__`)
	p.trackCmd(`echo "___GSCAN_END___"`)
	if !slices.Contains(p.Markers, "__RP_A__") || !slices.Contains(p.Markers, "___GSCAN_END___") {
		t.Fatalf("markers not captured: %v", p.Markers)
	}
	// heredoc delimiters are syntax, not markers
	p.trackCmd(`chpasswd <<'__GPW__'`)
	p.trackCmd(`u:x9-fake`)
	p.trackCmd(`__GPW__`)
	for _, m := range p.Markers {
		if m == "__GPW__" {
			t.Fatal("a heredoc delimiter is not a marker")
		}
	}
	// excluded tokens never merge
	p.trackCmd(`echo __DONE__`)
	if slices.Contains(p.Markers, "__DONE__") {
		t.Fatal("__DONE__ is on the exclusion list")
	}
}

func TestFamilyKeysSameSetPWSameFamily(t *testing.T) {
	a := &Profile{Tags: map[string]bool{}}
	b := &Profile{Tags: map[string]bool{}}
	a.trackCmd(`echo 'superset:Same-Fake-Pw-44' | chpasswd`)
	b.trackCmd(`echo 'superset:Same-Fake-Pw-44' | chpasswd`)
	ka := familyKeys(a)
	kb := familyKeys(b)
	var shared string
	for _, x := range ka {
		if strings.HasPrefix(x, "setpw:") && slices.Contains(kb, x) {
			shared = x
		}
	}
	if shared == "" {
		t.Fatalf("same password on the same user must give the same family key: %v vs %v", ka, kb)
	}
}

func TestFamilyKeysSameMarkerSameFamily(t *testing.T) {
	a := &Profile{Tags: map[string]bool{}}
	b := &Profile{Tags: map[string]bool{}}
	a.trackCmd(`echo ___GSCAN_END___`)
	b.trackCmd(`echo ___GSCAN_END___`)
	found := false
	for _, k := range familyKeys(a) {
		if k == "marker:___GSCAN_END___" && slices.Contains(familyKeys(b), k) {
			found = true
		}
	}
	if !found {
		t.Fatal("the same marker should produce the same family key")
	}
	// excluded marker → no key
	c := &Profile{Tags: map[string]bool{}}
	c.trackCmd(`echo __EOF__`)
	for _, k := range familyKeys(c) {
		if strings.HasPrefix(k, "marker:") {
			t.Fatalf("excluded marker must not merge: %v", k)
		}
	}
}

func TestNoSetPWInAbuseReport(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}, Logins: 3}
	p.trackCmd(`echo 'superset:Secret-Fake-Pw-99' | chpasswd`)
	p.trackCmd(`usermod -p '$6$xx$secretfakehash' root`)
	_, comment := abuseReport(p)
	if strings.Contains(comment, "Secret-Fake-Pw-99") || strings.Contains(comment, "secretfakehash") ||
		strings.Contains(comment, "setpw") || strings.Contains(comment, "superset") {
		t.Fatalf("set passwords must never reach the report: %q", comment)
	}
}

func TestCoveringTracksIntent(t *testing.T) {
	for _, cmd := range []string{
		`HISTFILE=/dev/null HISTSIZE=0 HISTFILESIZE=0; set +o history`,
		`unset HISTFILE`,
		`history -c`,
	} {
		for _, id := range intentsIn(cmd) {
			if id == "tracks" {
				goto next
			}
		}
		t.Fatalf("%q should show Covering tracks", cmd)
	next:
	}
}

// The shell's persisted account file is the authoritative source: heredocs
// and interactive passwd dialogs produce no parseable command text.
func TestShellAccountsTick(t *testing.T) {
	b := testBrain(t)
	dir := t.TempDir()
	t.Setenv("ATLAS_STATE_DIR", dir)
	// two IPs set the same password on the same user
	sum := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" // sha256("test")
	body := fmt.Sprintf(`{"users":{"superset":{"pw":%q,"by":"203.0.113.7","at":1700000001,"keys":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJY7WuDEtyHvU5bQPcScputb8iunEwKcZ408tOznX/DS bot\n"}}}`, sum)
	if err := os.WriteFile(filepath.Join(dir, "shell-accounts.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"203.0.113.7","Status":"Start","ID":"s1"}}`)
	b.shellAccountsTick()
	p := b.findProfile("203.0.113.7")
	if p == nil {
		t.Fatal("profile missing")
	}
	if len(p.SetPWD) != 1 || p.SetPWD[0] != "superset="+sum {
		t.Fatalf("accounts file digest should become the family key, got %v", p.SetPWD)
	}
	found := false
	for _, k := range p.Keys {
		if strings.HasPrefix(k, "ssh-ed25519 SHA256:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("planted authorized_keys should be fingerprinted: %v", p.Keys)
	}
	// the same entry twice is still one IOC
	b.shellAccountsTick()
	if len(p.SetPWD) != 1 || len(p.Keys) != 1 {
		t.Fatalf("re-reading the file must not duplicate IOCs: %v %v", p.SetPWD, p.Keys)
	}
}
