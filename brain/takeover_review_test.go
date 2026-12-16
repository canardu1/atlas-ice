package main

import (
	"slices"
	"strings"
	"testing"
)

func hasKey(p *Profile, prefix string) []string {
	var out []string
	for _, k := range familyKeys(p) {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

// The same planted password links two crews even on different users.
func TestSetPWLinksAcrossUsers(t *testing.T) {
	a := &Profile{Tags: map[string]bool{}}
	a.trackCmd(`echo 'superset:Rp-9xK2-mQ4z' | chpasswd`)
	b := &Profile{Tags: map[string]bool{}}
	b.trackCmd(`echo -e "Rp-9xK2-mQ4z\nRp-9xK2-mQ4z" | passwd`)
	ka, kb := hasKey(a, "setpw:"), hasKey(b, "setpw:")
	if len(ka) != 1 || len(kb) != 1 || ka[0] != kb[0] {
		t.Fatalf("same password, different users: %v vs %v", ka, kb)
	}
}

// A weak password is shown but never used to join crews: half the internet
// sets 123456.
func TestWeakSetPWIsNotAFamilyKey(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}}
	p.trackCmd(`echo 'root:123456' | chpasswd`)
	if k := hasKey(p, "setpw:"); len(k) != 0 {
		t.Fatalf("weak password became a family key: %v", k)
	}
	if len(p.SetPW) != 1 {
		t.Fatalf("it is still shown, masked: %v", p.SetPW)
	}
}

// Session B's one-liners run past 400 characters: every marker on the line
// counts, the last one too.
func TestMarkersAnywhereOnALongLine(t *testing.T) {
	key := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + strings.Repeat("Qx7", 120) + " probe@x"
	line := `echo __RP_A__; cd ~; chattr -ia .ssh; rm -rf .ssh && mkdir .ssh && echo "` + key + `" >> .ssh/authorized_keys; echo ___GSCAN_END___`
	p := &Profile{Tags: map[string]bool{}}
	p.trackCmd(line)
	for _, m := range []string{"__RP_A__", "___GSCAN_END___"} {
		if !slices.Contains(p.Markers, m) {
			t.Fatalf("marker %s missing: %v", m, p.Markers)
		}
	}
}

// The dossier (and the text copied from it) never shows a planted password
// in clear: the command lines that set one are masked like the chip list.
func TestDossierMasksSetPasswords(t *testing.T) {
	in := []string{
		`echo 'superset:Rp-9xK2-mQ4z' | chpasswd`,
		`echo -e "Rp-9xK2-mQ4z\nRp-9xK2-mQ4z" | passwd`,
		`chpasswd <<'__GPW__'`,
		`superset:Gx-7710-secret`,
		`__GPW__`,
		`usermod -p '$6$abc$def' superset`,
		`uname -a`,
	}
	out := maskSetPWLines(in)
	for _, l := range out {
		for _, secret := range []string{"9xK2-mQ4z", "7710-secret"} {
			if strings.Contains(l, secret) {
				t.Fatalf("password in clear: %q", l)
			}
		}
	}
	if out[0] != `echo 'superset:Rp-9…' | chpasswd` || out[3] != `superset:Gx-7…` || out[6] != `uname -a` {
		t.Fatalf("masked lines: %q", out)
	}
	if out[5] != in[5] {
		t.Fatalf("a hash is not a password, keep it: %q", out[5])
	}
}
