package main

import (
	"regexp"
	"slices"
)

// Programs we know by the way they work. Bots come back from other addresses
// with other passwords, but the program is the same and so are its questions.
// A program is named once enough of its own commands have been typed, in any
// order; commands every bot types (uname, ifconfig) are not in the list.

type knownTool struct {
	name string
	need int // how many of the steps, the first one included
	step []*regexp.Regexp
}

var knownTools = []knownTool{
	// Looks for logged-in Telegram accounts and for modems that receive
	// verification codes; first seen in December 2026.
	{"Telegram & SIM Scout", 3, []*regexp.Regexp{
		regexp.MustCompile(`TelegramDesktop/tdata|D877F783D5D3EF8C`),
		regexp.MustCompile(`^\s*/ip cloud print`),
		regexp.MustCompile(`qmuxd|qmux_connect_socket|/etc/config/simman`),
		regexp.MustCompile(`^\s*locate\s+D877F783D5D3EF8C`),
		regexp.MustCompile(`(?i)^\s*echo\s+["']?hi["']?\s*\|\s*cat -n`),
	}},
}

// toolsIn names the known programs behind a list of commands.
func toolsIn(cmds []string) []string {
	var out []string
	for _, t := range knownTools {
		seen, first := 0, false
		for i, re := range t.step {
			if slices.ContainsFunc(cmds, re.MatchString) {
				seen++
				first = first || i == 0
			}
		}
		if first && seen >= t.need {
			out = append(out, t.name)
		}
	}
	return out
}

// noteTools names the program behind an attacker's commands, once. Under b.mu.
func (b *brain) noteTools(p *Profile) {
	for _, name := range toolsIn(p.Cmdlog) {
		if slices.Contains(p.Tools, name) {
			continue
		}
		p.Tools = addUnique(p.Tools, name, 6)
		b.event(2, p.IP, "runs a program we know: "+name)
	}
}
