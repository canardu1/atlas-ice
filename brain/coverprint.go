package main

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The spectrogram of the Cover deck: every visit laid over the others from its first
// command, one row per command, one column per stretch of time. From the first command and
// not from the login: the log has whole seconds only, and not every visit shows its login.

const (
	coverKeyMax   = 400   // per visit
	coverKeyTotal = 30000 // in all; the oldest go first
	coverKeyChars = 60
)

// coverKey is one kind of command typed in one second of a visit.
type coverKey struct {
	S   int    `json:"s"` // seconds since the first command
	Fam string `json:"f"`
	Cmd string `json:"k"`
	N   int    `json:"n"`
	Bad int    `json:"b,omitempty"` // how many of them we answered wrong
}

// coverEdges are the seconds where the columns start; the last one has no end.
var coverEdges = func() []int {
	var e []int
	for _, x := range [][3]int{{0, 20, 1}, {20, 30, 2}, {30, 60, 5}, {60, 120, 10}, {120, 300, 30}, {300, 600, 60}} {
		for t := x[0]; t < x[1]; t += x[2] {
			e = append(e, t)
		}
	}
	return append(e, 600)
}()

func coverCol(sec int) int {
	i, exact := slices.BinarySearch(coverEdges, sec)
	if !exact {
		i--
	}
	return max(i, 0)
}

// the families, in the order of the page, and how many commands of each get their own row
var coverFams = []struct {
	id   string
	rows int
}{{"who", 6}, {"hw", 6}, {"test", 8}, {"rivals", 4}, {"loot", 4}, {"get", 4}, {"stay", 5}, {"wipe", 3}, {"rest", 2}}

// what a command is after: the first that matches
var coverFamRules = []struct {
	fam string
	re  *regexp.Regexp
}{
	{"test", regexp.MustCompile(`(?i)^/ip cloud|dockerenv|detect-virt|virt-what|dmidecode|hypervisor|/proc/(?:1|self)/cgroup|/systemd/container|/class/dmi|^wc -c <|^stat -c|/bin/ls\b|^echo hi \| cat -n|\b(?:cowrie|kippo|dionaea|honey\w*|beelzebub|opencanary)\b`)},
	{"wipe", regexp.MustCompile(`(?i)HISTFILE|^history -c|^(?:rm|shred|truncate|unlink)\b.*(?:/var/log|_history|wtmp|lastlog)|>\s*/var/log`)},
	{"loot", regexp.MustCompile(`(?i)tdata|^locate |\.aws\b|wallet|_history|/etc/shadow|/etc/passwd|\bid_(?:rsa|ed25519)|ttyGSM|ttyUSB|simman|smsd|qmux|mysqldump|\.env\b|\.git-credentials|/var/log/`)},
	{"stay", regexp.MustCompile(`(?i)\.ssh\b|^(?:sudo )?(?:chpasswd|passwd|useradd|usermod|chattr|lockr|adduser)\b|^crontab (?:[^-]|-$)|/etc/cron|sudoers|systemctl enable|rc\.local`)},
	{"rivals", regexp.MustCompile(`(?i)miner|\[mm\]iner|xmr|^(?:sudo )?(?:pkill|kill|killall|ps|top|htop)\b|^crontab -l`)},
	{"who", regexp.MustCompile(`(?i)ipinfo|ifconfig\.me|^(?:uname|id|whoami|hostname|uptime|w|who|last|ifconfig|ip|date|env|lsb_release)\b|/etc/(?:\S*release|debian_version|issue|hostname)|/proc/(?:version|uptime|sys/kernel)`)},
	{"get", regexp.MustCompile(`(?i)^(?:sudo )?(?:wget|curl|tftp|ftpget|busybox|scp|git|nohup|python3?|perl|apt|apt-get|yum)\b|^chmod (?:\+x|[0-7]*7[0-7]*) |^(?:sh|bash) \S|^(?:/tmp|/var/tmp|/dev/shm|\.)/`)},
	{"hw", regexp.MustCompile(`(?i)/proc/(?:cpuinfo|meminfo|loadavg)|^(?:nproc|free|lscpu|df|du|lspci|lsblk|nvidia-smi|mount)\b|/sys/block`)},
}

var (
	reKeyQuiet = regexp.MustCompile(`\s*(?:[12&]?>\s*/dev/null|2>&1)`)
	reKeyEcho  = regexp.MustCompile(`^(?:echo|printf)\b[^>]*$`)
	reKeyBlob  = regexp.MustCompile(`AAAA[A-Za-z0-9+/=]{8,}|[A-Za-z0-9+=]{24,}`)
	// loops, markers and filters that only shape the output of the command before them
	reKeyGlue = regexp.MustCompile(`^(?:(?:cd|if|then|else|elif|fi|for|while|until|do|done|case|esac|in|echo|printf|exit|return|true|false|read|sleep|set|export|print|sub|test|sort|uniq|xargs|cut|tr|awk|sed|column|tee)\b|\[|["'\-)]|\w+=)`)
	reKeyPipe = regexp.MustCompile(`^(?:grep|egrep|fgrep|head|tail|wc|cat)\b[^/<~]*$`)
)

// coverFam says what a simple command is after; "" for the glue of a script.
func coverFam(s string) string {
	if reKeyEcho.MatchString(s) && !strings.HasSuffix(s, "| cat -n") {
		return ""
	}
	for _, r := range coverFamRules {
		if r.re.MatchString(s) {
			return r.fam
		}
	}
	if reKeyGlue.MatchString(s) || reKeyPipe.MatchString(s) {
		return ""
	}
	return "rest"
}

func coverKeyName(s string) string {
	s = coverShow(normCmd(strings.TrimSpace(reKeyQuiet.ReplaceAllString(s, ""))), 400)
	return cut(reKeyBlob.ReplaceAllString(s, "…"), coverKeyChars)
}

// typed adds one line or script to the print of a visit. Under b.mu.
func (v *coverVisit) typed(now int64, cmd string, bad []coverVerdict) {
	sec := int(max(now-v.Start, 0))
	done := map[string]bool{}
	add := func(s string, wrong int) {
		fam := coverFam(s)
		name := coverKeyName(s)
		if fam == "" && wrong > 0 {
			fam = "rest"
		}
		if fam == "" || name == "" || done[name] {
			return
		}
		done[name] = true
		for i := len(v.Keys) - 1; i >= 0 && v.Keys[i].S == sec; i-- {
			if k := &v.Keys[i]; k.Cmd == name {
				k.N++
				k.Bad += wrong
				return
			}
		}
		if len(v.Keys) < coverKeyMax {
			v.Keys = append(v.Keys, coverKey{sec, fam, name, 1, wrong})
		}
	}
	for _, x := range bad { // first, so that the wrong ones are marked
		add(x.cmd, 1)
	}
	for _, p := range coverProbes {
		if p.id == "echo" && p.re.MatchString(cmd) {
			add("echo Hi | cat -n", 0)
			return
		}
	}
	for _, s := range coverSegs(cmd) {
		for _, w := range []string{"then ", "do ", "else "} {
			s = strings.TrimPrefix(s, w)
		}
		add(s, 0)
	}
}

// pruneKeys keeps the prints the page can still show.
func pruneKeys(vs []*coverVisit, now time.Time) {
	old, room := now.AddDate(0, 0, -coverDays-1).Unix(), coverKeyTotal
	for i := len(vs) - 1; i >= 0; i-- {
		v := vs[i]
		if room -= len(v.Keys); room < 0 || v.Last < old {
			v.Keys = nil
		}
	}
}

type coverRow struct {
	Fam string `json:"fam"`
	Cmd string `json:"cmd"` // "" for all the other commands of the family
}

type coverPrint struct {
	Edges []int      `json:"edges"`
	Rows  []coverRow `json:"rows"`
	coverLay
	at map[coverRow]int
}

type coverLay struct {
	Cells [][4]int `json:"cells"` // row, column, times typed, of which answered wrong
	Left  []int    `json:"left"`  // per column, visits whose last command is there or later
}

func newPrint(vs []*coverVisit) coverPrint {
	p := coverPrint{Edges: coverEdges, Rows: []coverRow{}, at: map[coverRow]int{}}
	type use struct {
		cmd    string
		n, bad int
	}
	seen := map[string]map[string]*use{}
	for _, v := range vs {
		once := map[string]bool{}
		for _, k := range v.Keys {
			if seen[k.Fam] == nil {
				seen[k.Fam] = map[string]*use{}
			}
			u := seen[k.Fam][k.Cmd]
			if u == nil {
				u = &use{cmd: k.Cmd}
				seen[k.Fam][k.Cmd] = u
			}
			if !once[k.Fam+k.Cmd] { // visits, so one long session does not choose the rows
				once[k.Fam+k.Cmd] = true
				u.n++
				if k.Bad > 0 {
					u.bad++
				}
			}
		}
	}
	for _, f := range coverFams {
		var us []*use
		for _, u := range seen[f.id] {
			us = append(us, u)
		}
		// a command we got wrong for several visits always has its own row
		slices.SortFunc(us, func(a, z *use) int {
			often := func(u *use) int { return min(u.bad/4, 1) }
			return cmp.Or(often(z)-often(a), z.n-a.n, strings.Compare(a.cmd, z.cmd))
		})
		top := us[:min(len(us), f.rows)]
		slices.SortFunc(top, func(a, z *use) int { return cmp.Or(z.n-a.n, strings.Compare(a.cmd, z.cmd)) })
		for _, u := range top {
			p.at[coverRow{f.id, u.cmd}] = len(p.Rows)
			p.Rows = append(p.Rows, coverRow{f.id, u.cmd})
		}
		if len(us) > f.rows {
			p.at[coverRow{f.id, ""}] = len(p.Rows)
			p.Rows = append(p.Rows, coverRow{f.id, ""})
		}
	}
	p.coverLay = p.of(vs)
	return p
}

// of lays some of the visits over each other, on the rows of the whole.
func (p coverPrint) of(vs []*coverVisit) coverLay {
	l := coverLay{Cells: [][4]int{}, Left: make([]int, len(p.Edges))}
	sum := map[[2]int][2]int{}
	for _, v := range vs {
		if len(v.Keys) == 0 {
			continue
		}
		for _, k := range v.Keys {
			row, ok := p.at[coverRow{k.Fam, k.Cmd}]
			if !ok {
				if row, ok = p.at[coverRow{k.Fam, ""}]; !ok {
					continue
				}
			}
			at := [2]int{row, coverCol(k.S)}
			sum[at] = [2]int{sum[at][0] + k.N, sum[at][1] + k.Bad}
		}
		for c := range coverCol(int(v.Last-v.Start)) + 1 {
			l.Left[c]++
		}
	}
	for at, n := range sum {
		l.Cells = append(l.Cells, [4]int{at[0], at[1], n[0], n[1]})
	}
	slices.SortFunc(l.Cells, func(a, z [4]int) int { return cmp.Or(a[0]-z[0], a[1]-z[1]) })
	return l
}
