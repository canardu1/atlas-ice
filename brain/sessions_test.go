package main

import (
	"slices"
	"strings"
	"testing"
)

// The nine commands of the program this trap was made for, in its order.
var sessionBot = []string{
	"/ip cloud print", "ifconfig", "uname -a", "cat /proc/cpuinfo",
	"ps | grep '[Mm]iner'", "ps -ef | grep '[Mm]iner'",
	"ls -la ~/.local/share/TelegramDesktop/tdata /home/*/.local/share/TelegramDesktop/tdata /dev/ttyGSM* /dev/ttyUSB-mod* /var/spool/sms/* /var/log/smsd.log /etc/smsd.conf* /usr/bin/qmuxd /var/qmux_connect_socket /etc/config/simman /dev/modem* /var/config/sms/*",
	"locate D877F783D5D3EF8Cs", "echo Hi | cat -n",
}

func play(b *brain, ip string, cmds ...string) *Profile {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range cmds {
		b.bestCommand(ip, c, false)
	}
	return b.S.Profiles[ip]
}

func TestSessionThiefOnlyForWhoTakes(t *testing.T) {
	b := testBrain(t)
	p := play(b, "198.51.100.7", sessionBot...)
	if p.Species != "recon" {
		t.Errorf("only looked, but is %s", p.Species)
	}
	if d := b.S.Decoys["sessions"]; d == nil || d.Hits != 2 || d.Big != 0 {
		t.Errorf("tile: %+v", d)
	}
	p = play(b, "198.51.100.7", "tar czf - /home/accounting/.local/share/TelegramDesktop/tdata")
	if p.Species != "sessions" || speciesByID("sessions").Name != "Session Thief" || speciesByID("sessions").Rarity != "rare" {
		t.Errorf("took it, but is %s", p.Species)
	}
	if d := b.S.Decoys["sessions"]; d.Hits != 3 || d.Big != 1 {
		t.Errorf("tile: %+v", d)
	}
}

func TestKnownProgramIsNamed(t *testing.T) {
	b := testBrain(t)
	for _, ip := range []string{"198.51.100.7", "203.0.113.9"} {
		p := play(b, ip, sessionBot...)
		if !slices.Equal(p.Tools, []string{"Telegram & SIM Scout"}) {
			t.Fatalf("%s: %v", ip, p.Tools)
		}
		n := 0
		for _, x := range p.Timeline {
			if strings.Contains(x.Msg, "Telegram & SIM Scout") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d timeline lines", n)
		}
	}
	// the commands in another order, and one missing: still the same program
	again := []string{sessionBot[7], sessionBot[0], sessionBot[8], sessionBot[6]}
	if p := play(b, "203.0.113.20", again...); len(p.Tools) != 1 {
		t.Errorf("not recognised: %v", p.Tools)
	}
	// a person who looks for the same folder is not the program
	if p := play(b, "203.0.113.30", "uname -a", "ifconfig", sessionBot[6], "ps -ef | grep '[Mm]iner'"); len(p.Tools) != 0 {
		t.Errorf("wrongly recognised: %v", p.Tools)
	}
	fs := b.computeFamilies()
	if len(fs) != 1 || fs[0].Size != 3 {
		t.Fatalf("families: %+v", fs)
	}
	found := false
	for _, tr := range familiesView(fs, true)[0]["traits"].([]map[string]any) {
		if tr["kind"] == "tool" && tr["value"] == "Telegram & SIM Scout" && tr["label"] == "same known program" {
			found = true
		}
	}
	if !found {
		t.Error("the family does not say which program it is")
	}
}
