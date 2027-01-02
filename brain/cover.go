package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Do they still believe the fake server? The Cover deck reads what attackers typed and
// what we answered, and looks for answers a real Linux would never give. Fixed rules, no
// model: the text of the attackers goes nowhere. Only the SSH shell, which claims to be an
// Ubuntu server; the Telnet one is a small router and lacks most commands on purpose.

const (
	coverDays      = 14 // what the page shows
	coverCrackDays = 30 // how long a crack stays listed
	coverKeep      = 90 * 24 * time.Hour
	coverGap       = 30 * time.Minute // a longer pause starts another visit
	coverMaxVisits = 5000
	coverMaxCracks = 200
	coverMaxAddr   = 5000
	coverUsual     = 4 // visits needed to say what is usual for a program
	coverShown     = 8
)

// coverVisit is one attacker at work, without a pause longer than coverGap.
type coverVisit struct {
	IP    string         `json:"ip"`
	Start int64          `json:"start"`
	Last  int64          `json:"last"`
	N     int            `json:"n"`              // commands
	Open  []string       `json:"open"`           // the first two, normalised: they name the program
	Test  map[string]int `json:"test,omitempty"` // test -> how many commands had been typed by then
	Wrong int            `json:"wrong,omitempty"`
	Miss  []string       `json:"miss,omitempty"` // asked for and not there
	Keys  []coverKey     `json:"keys,omitempty"` // what was typed and when, for the spectrogram

	said  map[string]string // the answers that cannot change within a visit
	tries int               // passwords tried after getting in
}

type coverCrack struct {
	ID    string          `json:"id"`
	Cmd   string          `json:"cmd"`
	Said  string          `json:"said"`
	Line  string          `json:"line,omitempty"` // the whole line it was part of, for the briefing
	N     int             `json:"n"`
	First int64           `json:"first"`
	Bad   int64           `json:"bad"`  // last wrong answer
	Good  int64           `json:"good"` // last right one
	Addr  map[string]bool `json:"addr"`
}

type coverState struct {
	Rules   int                    `json:"rules"` // the coverRules that called the cracks mended
	Version string                 `json:"version"`
	Updated int64                  `json:"updated"` // when this version started
	Visits  []*coverVisit          `json:"visits"`
	Cracks  map[string]*coverCrack `json:"cracks"`
}

// ---------- the rules ----------

var (
	// every Ubuntu has these
	coverFiles = wordSet(`/proc/cpuinfo /proc/meminfo /proc/version /proc/uptime /proc/loadavg /proc/mounts /proc/stat
		/proc/self/status /proc/self/cgroup /proc/self/mounts /proc/1/cgroup /proc/net/tcp /proc/net/dev /proc/net/route
		/etc/passwd /etc/shadow /etc/group /etc/hosts /etc/hostname /etc/os-release /etc/issue /etc/resolv.conf /etc/fstab
		/bin/ls /bin/sh /bin/bash /bin/cat /usr/bin/ls /usr/bin/env /usr/bin/python3 /dev/null /tmp /etc /root /home /var/log`)
	coverCmds = wordSet(`if then else fi for while until do done case esac cd echo export unset read test exit set trap wait
		ls cat head tail grep awk sed cut sort uniq wc tr find xargs stat file cp mv rm mkdir rmdir touch chmod chown chgrp chattr lsattr
		ln dd tar gzip gunzip base64 md5sum sha256sum uname hostname uptime whoami id who w last lastlog ps top free df du
		mount lscpu lsblk nproc date sleep kill pkill pgrep nohup env printenv history passwd useradd chpasswd crontab
		systemctl service ip ss bash sh python3 perl curl wget dmesg lspci which sudo su`)
	// always print something
	coverLoud = wordSet(`uname uptime whoami id ps top free df lscpu lsblk nproc date hostname lspci w ifconfig`)
	// cannot change while somebody is in
	coverFixed = map[string]bool{"uname -r": true, "uname -m": true, "uname -a": true, "nproc": true, "cat /proc/version": true, "cat /etc/os-release": true, "cat /proc/cpuinfo": true}

	reCoverNoCmd  = regexp.MustCompile(`^(?:-?(?:ba)?sh: |\S{1,80}: (?:line )?\d+: )?(?:line \d+: )?([\w./+-]{1,40}): (?:command )?not found$`)
	reCoverNoFile = regexp.MustCompile(`^\S{1,80}: \d+: cannot open ([^\s:]{1,120}): No such file$|^(?:-?bash|[\w.-]{1,20}|\S{1,80}: line \d+): (?:line \d+: )?(?:cannot (?:access|open|stat|statx) )?(?:'([^']{1,120})'|([^:'\s]{1,120})):? .*No such file or directory\)?$|^([\w.-]{1,20}): (?:cannot \w+ )?'?([^:']{1,120})'?: No such file or directory$`)
	reCoverShell  = regexp.MustCompile(`^\S{1,80}: (?:line )?\d+: `)
	reCoverNotArg = regexp.MustCompile(`^(?:%.*|[<>|]|-\w+)$`)
	reCoverSecret = regexp.MustCompile(`(?i)((?:pass(?:word)?|pwd|secret|token|api_?key)["']?\s*[=:]\s*["']?|passwd["']?\s*=\s*["']?|\bsshpass -p ?["']?|\bmysql(?:dump)?\b.* -p)[^\s"'&;|]+`)
	reCoverPiped  = regexp.MustCompile(`(\becho\s+(?:-\w+\s+)*)[^'"|;&\s][^|;&\n]*?(\s*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ch)?passwd\b)`) // echo NEW | passwd
	reCoverPlain  = regexp.MustCompile("[;|&<>$`(){}\n]")
	reCoverOwn    = regexp.MustCompile(`^(?:/tmp|/var/tmp|/dev/shm|/var/run|/run)/|^(?:\.|~)?/?[^/]*$`) // what they brought or left themselves
)

// coverRules goes up when "mended" gets stricter: what the old rules called mended is asked again.
const coverRules = 2

var (
	// a prompt, a goodbye: the model played the whole terminal
	reCoverPrompt = regexp.MustCompile(`^[\w.-]{1,32}@[\w.-]{1,64}:[^\s#$]{0,80}[#$](?:\s+(.*))?$`)
	reCoverClosed = regexp.MustCompile(`^Connection to \S+ closed\.?$`)
	reCoverStray  = regexp.MustCompile(`^(?:whoami|exit|logout|uname -a|ls -la)$`)
	reCoverSyntax = regexp.MustCompile("syntax error near unexpected token [`'](then|elif|else|fi|do|done|esac|})'")
	reCoverFunc   = regexp.MustCompile(`^[\w.:-]+\s*\(`)
	reCoverSpoken = regexp.MustCompile(`\b(?:echo|printf|cat|history|tail|head|grep|less|more|strings|ssh|exit|logout)\b`)

	// a remark about the answer, in place of the answer: the model wrote it
	reCoverAside = regexp.MustCompile(`(?i)^(?:[\w ]{0,30}\(no output[^)]{0,60}\)\.?|no output\.?|no help is available for this command\.?|invalid command: \S+ is not available in this shell.*)$`)
	reCoverGz    = regexp.MustCompile(`(?:^|/)(?:gzip|gunzip|zcat)$`)

	// what opens the words that close or go on
	coverOpens = map[string]string{"then": "if", "elif": "if", "else": "if", "fi": "if", "do": "do", "done": "do", "esac": "case", "}": "{"}
)

// coverChat finds a line that no command prints: what the model wrote after the answer.
func coverChat(cmd, out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if len(l) > 200 {
			continue
		}
		if reCoverPrompt.MatchString(l) && !strings.Contains(cmd, "@") && !strings.Contains(cmd, "history") {
			return l
		}
		// these can come out of a file or of a login
		if (reCoverClosed.MatchString(l) || reCoverStray.MatchString(l) && len(lines) > 1) && !strings.Contains(cmd, l) && !reCoverSpoken.MatchString(cmd) {
			return l
		}
	}
	return ""
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

type coverVerdict struct{ id, cmd, said string }

// missed reads one line of an answer: the program that complains and what it did not find.
func missedFile(line string) (tool, file string) {
	m := reCoverNoFile.FindStringSubmatch(line)
	if m == nil {
		return "", ""
	}
	if tool, _, _ = strings.Cut(line, ":"); reCoverShell.MatchString(line) {
		tool = "bash" // the shell itself, under the name of its script
	}
	return strings.TrimPrefix(tool, "-"), m[1] + m[2] + m[3] + m[5]
}

// coverSegs are the simple commands of a line or script.
func coverSegs(cmd string) []string {
	var out []string
	cmd = strings.NewReplacer(">&", ">\x00", "&>", "\x00>").Replace(cmd) // redirections do not end a command
	for _, s := range reCmdSep.Split(cmd, 400) {
		s = strings.Replace(strings.ReplaceAll(s, ">\x00", ">&"), "\x00>", "&>", 1)
		if s = strings.Trim(s, " \t(){}"); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func segVerb(s string) string {
	for _, w := range strings.Fields(strings.TrimLeft(s, "({ ")) {
		if w == "sudo" || w == "then" || w == "do" || w == "else" || w == "!" {
			continue
		}
		return w
	}
	return ""
}

// asking finds the simple command a wrong answer belongs to.
func asking(segs []string, tool, what string) string {
	for _, s := range segs {
		if tool == "" && segVerb(s) == what {
			return s
		}
	}
	for _, s := range segs {
		if strings.Contains(s, what) && (tool == "" || tool == "bash" || segVerb(s) == tool) {
			return s
		}
	}
	return ""
}

// coverJudge lists the answers in out that a real Linux would not have given to cmd.
func coverJudge(cmd, out string) []coverVerdict {
	var vs []coverVerdict
	add := func(id, seg, said string) {
		if seg != "" && !slices.ContainsFunc(vs, func(v coverVerdict) bool { return v.id == id }) {
			vs = append(vs, coverVerdict{id, seg, said})
		}
	}
	segs := coverSegs(cmd)
	if len(segs) == 0 {
		return nil
	}
	if strings.TrimSpace(out) == "" {
		if s := strings.TrimSpace(cmd); !reCoverPlain.MatchString(s) {
			verb := segVerb(s)
			f := strings.Fields(s)
			long := slices.ContainsFunc(f[1:], func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "l") && a != "--help" })
			if coverLoud[verb] && !strings.Contains(s, "=") && !(verb == "hostname" && len(f) > 1) && !(verb == "date" && len(f) > 1) || verb == "ls" && long && strings.Contains(f[1], "a") {
				add("mute:"+verb, s, "(nothing)")
			}
		}
		return vs
	}
	first := segs[max(slices.IndexFunc(segs, func(s string) bool { return coverFam(s) != "" }), 0)] // not a cd or a loop
	if l := coverChat(cmd, out); l != "" {
		add("chat", first, l)
	}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if reCoverAside.MatchString(l) && !strings.Contains(cmd, l) {
			add("aside", first, l)
			continue
		}
		if strings.HasPrefix(l, "gzip: ") && !strings.Contains(cmd, l) {
			add("unpack:gzip", coverUnpack(cmd, segs), l)
			continue
		}
		if m := reCoverSyntax.FindStringSubmatch(l); m != nil && len(l) < 200 && !strings.Contains(cmd, l) {
			// only when the script opens what it closes
			if words := strings.Fields(strings.NewReplacer(";", " ", "(", " ", ")", " ").Replace(cmd)); slices.Contains(words, coverOpens[m[1]]) {
				add("syntax", segs[0], l)
			}
			continue
		}
		if len(l) > 300 || !strings.Contains(l, "not found") && !strings.Contains(l, "No such file") {
			continue
		}
		// a script that prints the message itself is not an answer of ours
		if strings.Contains(cmd, l) && l != "command not found" {
			continue
		}
		if l == "command not found" {
			// the shell answers this on purpose to text meant for an AI
			if !reInjection.MatchString(cmd) {
				add("bare", first, l)
			}
			continue
		}
		if m := reCoverNoCmd.FindStringSubmatch(l); m != nil {
			if coverCmds[m[1]] {
				add("cmd:"+m[1], asking(segs, "", m[1]), l)
			}
			continue
		}
		tool, file := missedFile(l)
		switch {
		case file == "":
		case reCoverNotArg.MatchString(file):
			add("arg:"+tool, asking(segs, tool, ""), l)
		case coverFiles[file]:
			add("file:"+file, asking(segs, tool, file), l)
		}
	}
	return vs
}

// coverUnpack is the part of cmd that unpacks an archive typed in the command itself:
// H4sI is how one starts in base64.
func coverUnpack(cmd string, segs []string) string {
	if !strings.Contains(cmd, "H4sI") {
		return ""
	}
	for _, s := range segs {
		if reCoverGz.MatchString(segVerb(s)) {
			return s
		}
	}
	return ""
}

// coverRight tells whether cmd put the question of a known crack (asked) again, the same
// way, and showed its answer.
func coverRight(id, asked, cmd, out string) bool {
	kind, what, _ := strings.Cut(id, ":")
	switch kind { // here nothing at all is a good answer
	case "unpack":
		return coverUnpack(cmd, coverSegs(cmd)) != ""
	case "aside":
		return slices.ContainsFunc(coverSegs(cmd), func(s string) bool {
			return segVerb(s) == segVerb(asked) || reCoverFunc.MatchString(s) && reCoverFunc.MatchString(asked)
		})
	}
	if strings.TrimSpace(out) == "" {
		return false
	}
	switch kind {
	case "bare", "chat", "syntax":
		// the names in these scripts change every time: the same command, or a function again
		return slices.ContainsFunc(coverSegs(cmd), func(s string) bool {
			return segVerb(s) == segVerb(asked) || reCoverFunc.MatchString(s) && reCoverFunc.MatchString(asked)
		})
	case "twice":
		return strings.TrimSpace(cmd) == what
	}
	if kind == "mute" && reCoverPlain.MatchString(strings.TrimSpace(cmd)) { // what was printed may be its neighbour's
		return false
	}
	for _, s := range coverSegs(cmd) {
		if strings.Contains(s, "2>") { // the error would not show
			continue
		}
		verb := segVerb(s)
		switch kind {
		case "cmd", "mute":
			if verb == what || strings.HasPrefix(s, what+" ") {
				return true
			}
		case "arg":
			if verb == what && (strings.ContainsAny(s, "%<")) {
				return true
			}
		case "file":
			if strings.Contains(s, what) && verb == segVerb(asked) {
				return true
			}
		}
	}
	return false
}

// coverShould says what a real server would have answered.
func coverShould(id string) string {
	kind, what, _ := strings.Cut(id, ":")
	switch kind {
	case "file":
		return "every Linux has " + what
	case "arg":
		return what + " reads this as an option, not as a file"
	case "cmd":
		return what + " is part of every server"
	case "mute":
		return what + " always prints something, if only an error"
	case "twice":
		return "the same answer as before"
	case "chat":
		return "a command never prints a prompt, the next command or a goodbye"
	case "syntax":
		return "the script is right: bash runs it"
	case "aside":
		return "a program that has nothing to say prints nothing, not a remark"
	case "unpack":
		return "the archive is in the command: " + what + " unpacks it without a word"
	}
	return "bash names the command: “bash: line 1: …: command not found”"
}

// the ways they test us, in the order of the page
var coverProbes = []struct {
	id string
	re *regexp.Regexp
}{
	{"battery", regexp.MustCompile(`(?s)__SSHB_\d+__|(?:ec=\$\?.*){4}`)},
	{"virt", regexp.MustCompile(`(?i)dmidecode|/sys/class/dmi|systemd-detect-virt|virt-what|hypervisor|/\.dockerenv|/proc/1/cgroup`)},
	{"echo", regexp.MustCompile(`(?i)^\s*echo\s+["']?hi["']?\s*\|\s*cat -n`)},
	{"names", nil}, // intent.go knows them
	{"pass", nil},  // coverLogin
}

// programs known by the way they start
var coverNames = []struct {
	name string
	re   *regexp.Regexp
}{
	{"SSH key planter", regexp.MustCompile(`^cd ~; ?chattr -ia \.ssh; ?lockr -ia \.ssh`)},
	{"Battery of checks", regexp.MustCompile(`^echo __SSHB_`)},
	{"Telegram & SIM Scout", regexp.MustCompile(`^/ip cloud print`)},
	{"Disk surveyor", regexp.MustCompile(`^uname -s -v -n -r -m\nif command -v find`)},
	{"System profiler", regexp.MustCompile(`^uname -s -v -n -r -m\nuname -m`)},
	{"Shuffled profiler", regexp.MustCompile(`^(?:(?:uname -a|cat /proc/version|cat /etc/os-release) 2>/dev/null\n?){2}$`)},
}

func (v *coverVisit) program() (key, name string) {
	key = strings.Join(v.Open, "\n")
	for _, n := range coverNames {
		if n.re.MatchString(key) {
			return n.name, n.name
		}
	}
	if len(v.Open) < 2 {
		return "", ""
	}
	return key, ""
}

// ---------- collecting ----------

func (b *brain) coverFile() string { return filepath.Join(b.cfg.DataDir, "cover.json") }

func (b *brain) coverLoad() {
	raw, err := os.ReadFile(b.coverFile())
	if err == nil {
		err = json.Unmarshal(raw, &b.cover)
	}
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("cover: cover.json is broken (%v), starting again", err)
		}
		b.cover = coverState{}
	}
	c := &b.cover
	c.Visits = slices.DeleteFunc(c.Visits, func(v *coverVisit) bool { return v == nil })
	for id, k := range c.Cracks {
		if k == nil {
			delete(c.Cracks, id)
		} else if k.Addr == nil {
			k.Addr = map[string]bool{}
		}
	}
	if c.Cracks == nil {
		c.Cracks = map[string]*coverCrack{}
	}
	if c.Rules < coverRules {
		for id, k := range c.Cracks {
			if id == "bare" || strings.HasPrefix(id, "mute:") {
				k.Good = 0
			}
		}
		c.Rules, b.coverDirty = coverRules, err == nil
	}
	if c.Version != version || c.Updated == 0 {
		c.Version, c.Updated, b.coverDirty = version, time.Now().Unix(), b.coverDirty || err == nil
	}
	b.coverOpen = map[string]*coverVisit{}
	for _, v := range c.Visits {
		b.coverOpen[v.IP] = v
	}
}

func (b *brain) coverSave() {
	if b.coverDirty {
		b.coverDirty = false
		b.coverPrune(time.Now())
		writeJSON(b.coverFile(), b.cover)
	}
}

func (b *brain) coverPrune(now time.Time) {
	c, old := &b.cover, now.Add(-coverKeep).Unix()
	pruneKeys(c.Visits, now)
	c.Visits = slices.DeleteFunc(c.Visits, func(v *coverVisit) bool { return v.Last < old })
	if n := len(c.Visits) - coverMaxVisits; n > 0 {
		c.Visits = slices.Delete(c.Visits, 0, n)
	}
	for ip, v := range b.coverOpen {
		if v.Last < now.Add(-coverGap).Unix() {
			delete(b.coverOpen, ip)
		}
	}
	for id, k := range c.Cracks {
		if k.Bad < old {
			delete(c.Cracks, id)
		}
	}
}

// coverBackfill reads the shell log once, when there is no cover.json yet. What the older
// versions answered counts as waiting: this one may have fixed it.
func (b *brain) coverBackfill(path string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if path == "" || fileExists(b.coverFile()) {
		return
	}
	type event struct{ DateTime, Protocol, SourceIp, Status, Command, CommandOutput string }
	type seen struct {
		at time.Time
		event
		host string
	}
	var all []seen
	room := int64(labReadMax)
	files, _ := filepath.Glob(path + "*")
	sort.Slice(files, func(i, j int) bool {
		return len(files[i]) < len(files[j]) || len(files[i]) == len(files[j]) && files[i] < files[j]
	})
	for _, f := range files {
		room = labReadLog(f, room, func(l []byte) {
			var j struct {
				Event struct {
					event
					Metadata map[string]string
				} `json:"event"`
			}
			if json.Unmarshal(l, &j) != nil || j.Event.Protocol != "SSH" || j.Event.Command == "" {
				return
			}
			if at, err := time.Parse(time.RFC3339, j.Event.DateTime); err == nil {
				all = append(all, seen{at, j.Event.event, shellHost(j.Event.Metadata["host"])})
			}
		})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	for _, e := range all {
		if ip := clean(e.SourceIp); ip != "" && !b.allowed(ip) {
			b.coverCmd(e.at, ip, e.host, e.Command, e.CommandOutput)
		}
	}
	b.coverDirty = true
	_ = os.MkdirAll(b.cfg.DataDir, 0o750)
	b.coverSave()
	log.Printf("cover: %d visits and %d cracks from %d logged commands", len(b.cover.Visits), len(b.cover.Cracks), len(all))
}

// coverCmd takes one command and our answer. Under b.mu.
func (b *brain) coverCmd(at time.Time, ip, host, cmd, out string) {
	if ip == "" || strings.TrimSpace(cmd) == "" {
		return
	}
	now := at.Unix()
	v := b.coverOpen[ip]
	if v == nil || now-v.Last > int64(coverGap/time.Second) {
		v = &coverVisit{IP: ip, Start: now}
		b.coverOpen[ip] = v
		b.cover.Visits = append(b.cover.Visits, v)
	}
	b.coverDirty = true
	v.Last = max(v.Last, now)
	v.N++
	if len(v.Open) < 2 {
		v.Open = append(v.Open, coverShow(normCmd(cmd), 120))
	}
	test := func(id string) {
		if v.Test == nil {
			v.Test = map[string]int{}
		}
		v.Test[id] = v.N
	}
	for _, p := range coverProbes {
		if p.re != nil && p.re.MatchString(cmd) {
			test(p.id)
		}
	}
	if slices.Contains(intentsIn(cmd), "hpcheck") {
		test("names")
	}
	bad := coverJudge(cmd, out)
	made := slices.ContainsFunc(bad, func(x coverVerdict) bool { return x.id == "chat" || x.id == "syntax" || x.id == "aside" })
	if q := strings.TrimSpace(cmd); coverFixed[q] && strings.TrimSpace(out) != "" {
		if v.said == nil {
			v.said = map[string]string{}
		}
		was, known := v.said[host+"\n"+q]
		if a := strings.TrimSpace(out); known && was != a {
			bad = append(bad, coverVerdict{"twice:" + q, q, a})
		} else {
			v.said[host+"\n"+q] = a
		}
	}
	for id, k := range b.cover.Cracks {
		if now > k.Good && !made && !slices.ContainsFunc(bad, func(x coverVerdict) bool { return x.id == id }) && coverRight(id, k.Cmd, cmd, out) {
			k.Good = now
		}
	}
	v.typed(now, cmd, bad)
	for _, x := range bad {
		v.Wrong++
		k := b.cover.Cracks[x.id]
		if k == nil {
			if len(b.cover.Cracks) >= coverMaxCracks {
				continue
			}
			k = &coverCrack{ID: x.id, First: now, Addr: map[string]bool{}}
			b.cover.Cracks[x.id] = k
		}
		k.N++
		if now >= k.Bad {
			k.Bad, k.Cmd, k.Said, k.Line = now, coverShow(x.cmd, 100), coverShow(x.said, 140), coverLine(cmd, x.cmd)
		}
		if len(k.Addr) < coverMaxAddr {
			k.Addr[ip] = true
		}
	}
	for _, m := range coverMissing(cmd, out) {
		if len(v.Miss) < 30 && !slices.Contains(v.Miss, m) {
			v.Miss = append(v.Miss, m)
		}
	}
}

// coverMissing lists what they asked for that is rightly not here.
func coverMissing(cmd, out string) []string {
	var ms []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if len(l) > 300 || strings.Contains(cmd, l) {
			continue
		}
		if m := reCoverNoCmd.FindStringSubmatch(l); m != nil {
			if !coverCmds[m[1]] && !strings.Contains(m[1], "/") {
				ms = append(ms, m[1])
			}
		} else if _, f := missedFile(l); f != "" && strings.Contains(f, "/") && !coverFiles[f] && !reCoverNotArg.MatchString(f) && !reCoverOwn.MatchString(f) {
			ms = append(ms, coverShow(f, 60))
		}
	}
	return ms
}

// coverLogin looks for the oldest test of all: having got in, they come back with a
// password that cannot be right. A few of them; many are a word list. Under b.mu.
func (b *brain) coverLogin(at time.Time, ip, pw string) {
	v := b.coverOpen[ip]
	if v == nil || at.Unix()-v.Last > int64(coverGap/time.Second) {
		return
	}
	if v.tries++; v.tries > 4 {
		if v.Test["pass"] != 0 {
			delete(v.Test, "pass")
			b.coverDirty = true
		}
		return
	}
	if looksRandom(pw) {
		if v.Test == nil {
			v.Test = map[string]int{}
		}
		v.Test["pass"], b.coverDirty = v.N, true
	}
}

// looksRandom: letters and digits in no order a person would choose.
func looksRandom(pw string) bool {
	if len(pw) < 8 || len(pw) > 64 {
		return false
	}
	class := func(r rune) int {
		switch {
		case r >= '0' && r <= '9':
			return 1
		case r >= 'a' && r <= 'z':
			return 2
		case r >= 'A' && r <= 'Z':
			return 3
		}
		return 4
	}
	turns, last, seen := 0, 0, map[int]bool{}
	for _, r := range pw {
		c := class(r)
		if last != 0 && c != last {
			turns++
		}
		last, seen[c] = c, true
	}
	return turns >= 4 && len(seen) >= 2 && turns*3 >= len(pw)
}

// coverMask hides the passwords and keys of a line or script.
func coverMask(s string) string {
	s = maskKeys(strings.Join(maskSetPWLines(strings.Split(s, "\n")), "\n"))
	return reCoverSecret.ReplaceAllString(reCoverPiped.ReplaceAllString(s, "$1…$2"), "$1…")
}

func coverShow(s string, n int) string {
	return cut(coverMask(s), n)
}

// ---------- the page ----------

type coverDay struct {
	Day    string `json:"day"`
	Visits int    `json:"visits"`
	Wrong  int    `json:"wrong"`
}

type coverCrackView struct {
	ID     string `json:"id"`
	State  string `json:"state"` // open, waiting, held
	Cmd    string `json:"cmd"`
	Said   string `json:"said"`
	Should string `json:"should"`
	Addr   int    `json:"addr"`
	N      int    `json:"n"`
	First  int64  `json:"first"`
	Bad    int64  `json:"bad"`
	Good   int64  `json:"good"`
}

type coverProbeView struct {
	ID   string `json:"id"`
	Addr int    `json:"addr"`
	On   int    `json:"on"`  // visits that went on after the test
	End  int    `json:"end"` // visits that ended with it
}

type coverProgram struct {
	Name   string   `json:"name"`
	Open   string   `json:"open"`
	Addr   int      `json:"addr"`
	Usual  float64  `json:"usual"`
	Short  int      `json:"short"`
	Long   int      `json:"long"`
	Visits [][2]int `json:"visits"` // day (index in days), commands
	Print  coverLay `json:"print"`
}

type coverWish struct {
	Name  string `json:"name"`
	Addr  int    `json:"addr"`
	Leave bool   `json:"leave,omitempty"` // right to be missing: nothing to do
	AI    bool   `json:"ai,omitempty"`    // a web path the AI answers
}

type coverViewT struct {
	State    string           `json:"state"` // open, holds, quiet
	Now      int64            `json:"now"`
	Updated  int64            `json:"updated"`
	Open     int              `json:"open"`
	Waiting  int              `json:"waiting"`
	Visits   int              `json:"visits"`
	Addr     int              `json:"addr"`
	Days     []coverDay       `json:"days"`
	Print    coverPrint       `json:"print"`
	Cracks   []coverCrackView `json:"cracks"`
	Probes   []coverProbeView `json:"probes"`
	Programs []coverProgram   `json:"programs"`
	Wish     []coverWish      `json:"wish"`
	Web      []coverWish      `json:"web"`
}

// wishOrder puts the ideas first: what is right to be missing must not push them off
// the list, and what nothing answers comes before what the AI does.
func wishOrder(a, z coverWish) int {
	if a.Leave != z.Leave {
		if z.Leave {
			return -1
		}
		return 1
	}
	if a.AI != z.AI {
		if z.AI {
			return -1
		}
		return 1
	}
	return cmp.Or(z.Addr-a.Addr, strings.Compare(a.Name, z.Name))
}

// Programs and files a real Ubuntu server lacks too: most belong to routers and modems, and
// all together they would look wrong here. A name may be the pattern as typed (/dev/modem*).
var coverNotHere = regexp.MustCompile(`^(?:lockr|/dev/modem[^/]*|/dev/ttyUSB-mod[^/]*|/etc/config/simman|/usr/bin/qmuxd|/var/config/sms(?:/.*)?|/var/qmux_connect_socket|/root/\.local/share/TelegramDesktop/tdata(?:/.*)?)$`)

// Requests every website gets, from browsers and crawlers.
var coverOrdinary = map[string]bool{"/favicon.ico": true, "/sitemap.xml": true, "*": true}

// coverWishes lists what the visits asked for and did not find, by number of addresses.
func coverWishes(vs []*coverVisit) []coverWish {
	who := map[string]map[string]bool{}
	for _, v := range vs {
		for _, m := range v.Miss {
			if who[m] == nil {
				who[m] = map[string]bool{}
			}
			who[m][v.IP] = true
		}
	}
	out := []coverWish{}
	for name, ips := range who {
		out = append(out, coverWish{Name: name, Addr: len(ips), Leave: coverNotHere.MatchString(name)})
	}
	slices.SortFunc(out, wishOrder)
	return out
}

// coverView must be called with b.mu held.
func (b *brain) coverView(now time.Time) coverViewT {
	c := &b.cover
	v := coverViewT{State: "quiet", Now: now.Unix(), Updated: c.Updated, Cracks: []coverCrackView{}, Programs: []coverProgram{}, Wish: []coverWish{}, Web: []coverWish{}}
	idx := map[string]int{}
	for i := range coverDays {
		d := now.AddDate(0, 0, i-coverDays+1).Format("2006-01-02")
		idx[d] = i
		v.Days = append(v.Days, coverDay{Day: d})
	}
	ips := map[string]bool{}
	probes := map[string]*coverProbeView{}
	probeIPs := map[string]map[string]bool{}
	mark := func(m map[string]map[string]bool, k, ip string) {
		if m[k] == nil {
			m[k] = map[string]bool{}
		}
		m[k][ip] = true
	}
	for _, p := range coverProbes {
		probes[p.id] = &coverProbeView{ID: p.id}
	}
	type group struct {
		coverProgram
		ips map[string]bool
		all []*coverVisit
	}
	groups := map[string]*group{}
	var shown []*coverVisit
	for _, x := range c.Visits {
		day, ok := idx[time.Unix(x.Start, 0).In(now.Location()).Format("2006-01-02")]
		if !ok {
			continue
		}
		v.Visits++
		shown = append(shown, x)
		ips[x.IP] = true
		v.Days[day].Visits++
		v.Days[day].Wrong += x.Wrong
		for id, at := range x.Test {
			p := probes[id]
			if p == nil {
				continue
			}
			mark(probeIPs, id, x.IP)
			if x.N > at {
				p.On++
			} else {
				p.End++
			}
		}
		if key, name := x.program(); key != "" {
			g := groups[key]
			if g == nil {
				g = &group{coverProgram{Name: name, Open: cut(x.Open[0], 80)}, map[string]bool{}, nil}
				groups[key] = g
			}
			g.ips[x.IP] = true
			g.all = append(g.all, x)
			g.Visits = append(g.Visits, [2]int{day, x.N})
		}
	}
	v.Addr = len(ips)
	for _, p := range coverProbes {
		probes[p.id].Addr = len(probeIPs[p.id])
		v.Probes = append(v.Probes, *probes[p.id])
	}
	v.Print = newPrint(shown)
	for _, g := range groups {
		if len(g.Visits) < coverUsual {
			continue
		}
		g.Addr = len(g.ips)
		g.Print = v.Print.of(g.all)
		n := make([]int, len(g.Visits))
		for i, x := range g.Visits {
			n[i] = x[1]
		}
		slices.Sort(n)
		g.Usual = float64(n[(len(n)-1)/2]+n[len(n)/2]) / 2
		for _, x := range n {
			if float64(x) < g.Usual/2 {
				g.Short++
			} else if float64(x) >= g.Usual*2 {
				g.Long++
			}
		}
		slices.SortFunc(g.Visits, func(a, z [2]int) int { return cmp.Or(a[0]-z[0], a[1]-z[1]) })
		v.Programs = append(v.Programs, g.coverProgram)
	}
	slices.SortFunc(v.Programs, func(a, z coverProgram) int {
		return cmp.Or(len(z.Visits)-len(a.Visits), strings.Compare(a.Name+a.Open, z.Name+z.Open))
	})
	v.Programs = v.Programs[:min(len(v.Programs), 8)]
	v.Wish = coverWishes(shown)
	v.Wish = v.Wish[:min(len(v.Wish), coverShown)]
	for path, n := range b.wk.Misses {
		if b.wk.AIPages[path] == 0 {
			v.Web = append(v.Web, coverWish{Name: coverShow(path, 60), Addr: n, Leave: coverOrdinary[path]})
		}
	}
	for path, n := range b.wk.AIPages { // one row a path, with every request no fixed page took
		v.Web = append(v.Web, coverWish{Name: coverShow(path, 60), Addr: n + b.wk.Misses[path], Leave: coverOrdinary[path], AI: true})
	}
	slices.SortFunc(v.Web, wishOrder)
	v.Web = v.Web[:min(len(v.Web), 6)]

	old := now.AddDate(0, 0, -coverCrackDays).Unix()
	for _, k := range c.Cracks {
		if k.Bad < old {
			continue
		}
		x := coverCrackView{k.ID, "open", k.Cmd, k.Said, coverShould(k.ID), len(k.Addr), k.N, k.First, k.Bad, k.Good}
		switch {
		case k.Good > k.Bad:
			x.State = "held"
		case k.Bad < c.Updated:
			x.State = "waiting"
			v.Waiting++
		default:
			v.Open++
		}
		v.Cracks = append(v.Cracks, x)
	}
	rank := map[string]int{"open": 0, "waiting": 1, "held": 2}
	slices.SortFunc(v.Cracks, func(a, z coverCrackView) int {
		return cmp.Or(rank[a.State]-rank[z.State], z.Addr-a.Addr, strings.Compare(a.ID, z.ID))
	})
	v.Cracks = v.Cracks[:min(len(v.Cracks), 20)]
	switch {
	case v.Open > 0:
		v.State = "open"
	case v.Visits > 0 || len(v.Cracks) > 0:
		v.State = "holds"
	}
	return v
}

func (b *brain) coverAPI(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	j, err := json.Marshal(b.coverView(time.Now()))
	b.mu.Unlock()
	if err != nil {
		http.Error(w, fmt.Sprint("cover: ", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.Write(j)
}
