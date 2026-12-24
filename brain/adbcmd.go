package main

import (
	"regexp"
	"slices"
	"strings"
)

// What the commands on the fake Android Debug Bridge are worth: some only ask whether
// somebody is there, and banning for those would hide the command that comes next.

var (
	// no quoting tricks, redirections, pipes, variables or substitutions
	reADBPlain = regexp.MustCompile(`^[\w ./:=,@%+?!'"-]+$`)
	reADBSplit = regexp.MustCompile(`&&|[;\n]`)
	// read-only whatever their arguments are
	adbReads = map[string]bool{"echo": true, "id": true, "whoami": true, "uname": true, "getprop": true, "pwd": true, "ls": true, "ps": true, "df": true, "uptime": true, "nproc": true, "free": true}
	// read-only exactly like this: with other arguments they change something
	reADBExact = regexp.MustCompile(`^(?:date|hostname|cat /proc/(?:cpuinfo|meminfo|version|uptime|loadavg)|pm list packages(?: -[a-z0-9])*)$`)
	// programs of the device itself; reRan stops at the first folder
	reSystemBin = regexp.MustCompile(`^/(?:system|vendor|bin|sbin)(?:/|$)`)
	reADBStart  = regexp.MustCompile(`\b(?:pm|cmd package) install\b|\bam (?:start|startservice|start-foreground-service)\b`)
)

const adbHarmlessMax = 200 // a check is short: a long line is not read to its end

// adbHarmless tells whether a command only looks. It is a list of what is allowed:
// anything it does not know is treated as an attack.
func adbHarmless(cmd string) bool {
	if len(cmd) > adbHarmlessMax {
		return false
	}
	seen := false
	for _, seg := range reADBSplit.Split(cmd, -1) {
		if seg = strings.Trim(seg, " "); seg == "" {
			continue
		}
		seen = true
		if !reADBPlain.MatchString(seg) || strings.Count(seg, "'")%2 != 0 || strings.Count(seg, `"`)%2 != 0 {
			return false
		}
		if f := strings.Fields(seg); !adbReads[f[0]] && !reADBExact.MatchString(strings.Join(f, " ")) {
			return false
		}
	}
	return seen
}

// adbRecruits tells whether a command downloads, installs or starts something: the
// proof needed to call somebody a botnet recruiter.
func adbRecruits(cmd string) bool {
	if speciesByID("botnet").Re.MatchString(cmd) || speciesByID("dropper").Re.MatchString(cmd) || reADBStart.MatchString(cmd) {
		return true
	}
	for _, re := range []*regexp.Regexp{reRan, reInterp} {
		for _, m := range re.FindAllStringSubmatch(cmd, -1) {
			if f, ok := fileIOC(m[1]); ok && !reSystemBin.MatchString(f) {
				return true
			}
		}
	}
	return false
}

// dropLabelPayloads removes the files invented before v1.34.1, when the ">" of a label
// like "adb> " was read as a redirection. A name with any other explanation stays, and
// so does everything when the log is full and its older commands are gone.
func (p *Profile) dropLabelPayloads() {
	if len(p.Payloads) == 0 || len(p.Cmdlog) >= cmdlogMax {
		return
	}
	invented, real := map[string]bool{}, map[string]bool{}
	for _, c := range p.Cmdlog {
		bare := c
		for _, label := range []string{"adb> ", "redis> ", "mcp> "} {
			if s, ok := strings.CutPrefix(c, label); ok {
				bare = s
				for _, f := range payloadsIn(c) {
					invented[f] = true
				}
			}
		}
		for _, f := range payloadsIn(bare) {
			real[f] = true
		}
	}
	for _, s := range p.Sample { // files sent whole
		for _, how := range []string{"adb push ", "ftp put "} {
			if f, ok := strings.CutPrefix(s, how); ok {
				real[f] = true
			}
		}
	}
	gone := func(f string) bool { return invented[f] && !real[f] }
	p.Timeline = slices.DeleteFunc(p.Timeline, func(x Beat) bool {
		f, ok := strings.CutPrefix(x.Msg, "dropped ")
		return ok && gone(f) && slices.Contains(p.Payloads, f)
	})
	p.Payloads = slices.DeleteFunc(p.Payloads, gone)
}
