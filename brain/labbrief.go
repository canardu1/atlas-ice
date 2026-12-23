package main

// What a script does, in plain words. Fixed rules read the steps, with what is
// encoded in them opened first, and pick sentences written here: no LLM, and
// nothing an attacker typed ends up in a sentence. Hosts and file names are
// shown apart, and only when they look like one.

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	labHostsMax = 20 // servers kept of one script
	labFilesMax = 6  // files kept of one server
	labFileMax  = 60
)

// labHost is a server a script fetches something from.
type labHost struct {
	Host   string   `json:"host"`
	Ports  []string `json:"ports,omitempty"` // only the unusual ones
	Files  []string `json:"files"`
	Shared bool     `json:"shared,omitempty"` // a service everybody uses: not to be blocked
}

// labFacts is what the rules recognised, and what a sentence needs to know.
type labFacts struct {
	has    map[string]bool
	script bool // what it downloads is a script
	lo, hi int  // minutes between two runs of its timer, 0 when unknown
}

type labBrief struct {
	Tags    []string  `json:"tags"`    // one technique a step, "" for the glue between commands
	Unknown int       `json:"unknown"` // steps no rule recognised
	Hosts   []labHost `json:"hosts"`
	Drops   []string  `json:"drops,omitempty"` // where it uploads its files
	facts   labFacts
	marks   []string // what would tie it to another script: see labMarkWhy
}

// labFact is one thing a script can do. The order is the order in the sentence.
type labFact struct {
	id, phase, say string
	strong         bool // enough by itself to be worth a look
}

var labFactList = []labFact{
	{"escape", "bring", "tries to break out of the container", false},
	{"download", "bring", "downloads a program", true},
	{"upload", "bring", "uploads a file", true},
	{"module", "bring", "loads its own module into the service", true},
	{"replica", "bring", "makes this service copy its data from their server", true},
	{"exploit", "bring", "tries a known hole in the software", false},
	{"timer", "stay", "sets a timer to run again", false},
	{"key", "stay", "leaves its own SSH key to come back", true},
	{"user", "stay", "gives itself an admin account", true},
	{"password", "stay", "changes the password to keep others out", false},
	{"service", "stay", "starts again with the server", false},
	{"mine", "profit", "mines cryptocurrency", true},
	{"ransom", "profit", "leaves a ransom note", true},
	{"heist", "profit", "tries to empty the fake wallet", false},
	{"history", "hide", "clears the command history", false},
	{"kill", "hide", "kills other programs, often rival malware", false},
	{"firewall", "hide", "changes the firewall", false},
	{"wipe", "hide", "deletes containers or data", false},
	{"creds", "look", "looks for passwords and keys saved in files", false},
	{"trap", "look", "checks whether this server is a trap", false},
	{"recon", "look", "asks what kind of machine this is", false},
	{"tidy", "hide", "removes files", false}, // when there is nothing else to say
}

var labFactRe = map[string]*regexp.Regexp{
	"escape":   labTechs[0].Re,
	"upload":   regexp.MustCompile(`^(?:scp\s+-\w*t|upload\b)`),
	"module":   regexp.MustCompile(`(?i)^module\b`),
	"replica":  regexp.MustCompile(`(?i)^slaveof\s+[^\s]*\.`),
	"exploit":  regexp.MustCompile(`^exploit\b`),
	"timer":    regexp.MustCompile(`(?i)\* \* \* \*|@(?:hourly|daily|weekly|reboot)\b|\|\s*crontab\b`),
	"key":      regexp.MustCompile(`(?i)\bssh-(?:rsa|dss|ed25519)\s+AAAA|(?:>|-O|-o)\s*\S*authorized_keys`),
	"user":     regexp.MustCompile(`(?i)\b(?:useradd|adduser)\b|>>?\s*/etc/(?:sudoers|passwd)`),
	"password": regexp.MustCompile(`(?i)\bchpasswd\b|\|\s*passwd\b|\bpasswd\s*<<`),
	"service":  regexp.MustCompile(`(?i)\bsystemctl\s+enable\b|>>?\s*\S*rc\.local`),
	"heist":    regexp.MustCompile(`^heist\b`),
	"history":  regexp.MustCompile(`(?i)\bHIST(?:FILE|SIZE|FILESIZE)=|\bunset\s+HIST|\bhistory\s+-\w*c|set \+o history|\brm\b.*\.bash_history`),
	"kill":     regexp.MustCompile(`(?i)\b(?:pkill|killall)\b|\bkill\s+-`),
	"firewall": regexp.MustCompile(`(?i)\biptables\s+(?:-\w+\s+\w+\s+)?-[IDAFPX]\b|\bufw\s+disable\b|\bsetenforce\s+0`),
	"wipe":     regexp.MustCompile(`(?i)^(?:delete|flush)\w*\b`),
	"creds":    regexp.MustCompile(`(?i)DB_PASS|wp-config|\.env\b|/etc/shadow|id_rsa|id_ed25519|\.aws/|\.git-credentials|Login Data`),
	"trap":     regexp.MustCompile(`(?i)cowrie|honeypot|kippo|dionaea`),
}

var (
	reLabEvery   = regexp.MustCompile(`(\*(?:/(\d{1,2}))?) \* \* \* \*`)
	reLabWhich   = regexp.MustCompile(`(?i)\bcase\b.*(?:uname|x86|arm|mips)`)
	reLabRival   = regexp.MustCompile(`(?i)\b(?:pkill|killall|kill|pidof|pgrep|grep|ps)\b|^for\s`)
	reLabMoney   = regexp.MustCompile(`(?i)bitcoin|\bbtc\b|\bpay|recover`)
	reLabToShell = regexp.MustCompile(`(?i)\|\s*(?:sudo\s+)?(?:/\S+/)?(?:(?:ba|da|a)?sh|perl|python[\d.]*)\b`)
	reLabIsText  = regexp.MustCompile(`(?i)\.(?:sh|pl|py|php|js)$`)
	reLabDrop    = regexp.MustCompile(`^scp\s+-\w*t\w*\s+["']?([^"'\s;]+)`)
	reLabOddPath = regexp.MustCompile(`[^\w.~/-]+`)
	reLabGlue    = regexp.MustCompile(`^(?:(?:cd|do|done|then|else|fi|if|for|while|case|esac|echo|printf|mkdir|touch|sleep|exit|exec|export|set|unset|true|cat|head|awk|type|read|mount|query|payload|ransom|config|sync|wait|break|command|mv|cp|ln|apt-get|apt|yum|apk)\b|\[|[(){}]|\w+=|\S+\))`)

	reLabURL    = regexp.MustCompile("(?i)\\b(https?|ftp|tftp)://([^\\s\"'<>|;&)`]+)")
	reLabGets   = regexp.MustCompile(`(?i)\b(?:wget|curl|cd1|wd1|tftp|ftpget|lwp-download|urllib\w*|urlopen|requests|fetch)\b`)
	reLabBare   = regexp.MustCompile(`(?i)\b(?:wget|curl|cd1|wd1)\b([^|;&\n]*)`)
	reLabFTP    = regexp.MustCompile(`(?i)\b(?:tftp|ftpget)\b([^|;&\n]*)`)
	reLabDevTCP = regexp.MustCompile(`/dev/tcp/([\w.-]+)/(\d{1,5})\b`)
	reLabMaster = regexp.MustCompile(`(?i)\bslaveof\s+([\w.-]+)\s+(\d{1,5})\b`)
	reLabName   = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$`)
	reLabNewl   = regexp.MustCompile(`(?:\\[nrt])+(?:["*\\].*)?$`)
	reLabVar    = regexp.MustCompile("\\$(?:\\(.*|\\{[^}]*\\}?|\\w+)|`.*|%.*")
	reLabOdd    = regexp.MustCompile(`[^\w.*/-]+`)
	reLabKey    = regexp.MustCompile(`(?i)\bssh-(?:rsa|dss|ed25519)\s+(AAAA[A-Za-z0-9+/=]{30,})`)
	reLabFolder = regexp.MustCompile(`^[A-Za-z0-9]{5,24}$`)
	reLabArch   = regexp.MustCompile(`(?i)^(?:x86|x64|amd|arm|aarch|mips|i\d86|ppc|linux|win|sh\d|v\d)`)
)

// labEverybody are services that also carry good things: they are shown, but
// they are nobody's server.
var labEverybody = strings.Fields(`github.com githubusercontent.com github.io gitlab.com bitbucket.org sourceforge.net
	pastebin.com paste.ee termbin.com transfer.sh file.io catbox.moe 0x0.st bit.ly tinyurl.com discordapp.com discord.com
	dropbox.com dropboxusercontent.com google.com googleapis.com amazonaws.com windows.net cloudflare.com telegram.org
	debian.org ubuntu.com alpinelinux.org centos.org docker.com docker.io npmjs.org pypi.org pythonhosted.org nodejs.org golang.org`)

func labShared(host string) bool {
	return slices.ContainsFunc(labEverybody, func(s string) bool { return host == s || strings.HasSuffix(host, "."+s) })
}

// labHostOK says a text is the name or address of a server out there.
func labHostOK(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate()
	}
	return len(host) <= 253 && reLabName.MatchString(host)
}

// labFileOf is the last piece of a path, with its folder when a variable is all
// there is of the name.
func labFileOf(path string) string {
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	path = reLabOdd.ReplaceAllString(reLabVar.ReplaceAllString(path, "*"), "")
	dir, file := "", path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		dir, file = path[:i], path[i+1:]
	}
	if file == "*" {
		if dir = dir[strings.LastIndexByte(dir, '/')+1:]; dir == "" {
			return ""
		}
		file = dir + "/*"
	}
	if len(file) > labFileMax {
		file = file[:labFileMax-3] + "..."
	}
	return file
}

type labHostList struct {
	all     []labHost
	folders []string
}

func (l *labHostList) add(host, port, path string) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !labHostOK(host) {
		return
	}
	i := slices.IndexFunc(l.all, func(h labHost) bool { return h.Host == host })
	if i < 0 {
		if len(l.all) >= labHostsMax {
			return
		}
		i = len(l.all)
		l.all = append(l.all, labHost{Host: host, Files: []string{}, Shared: labShared(host)})
	}
	h := &l.all[i]
	if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 && !slices.Contains(h.Ports, port) && len(h.Ports) < labFilesMax {
		h.Ports = append(h.Ports, port)
	}
	if f := labFileOf(path); f != "" && !slices.Contains(h.Files, f) && len(h.Files) < labFilesMax {
		h.Files = append(h.Files, f)
	}
	if parts := strings.Split(path, "/"); !h.Shared && len(parts) > 1 {
		for _, p := range parts[:len(parts)-1] {
			if reLabFolder.MatchString(p) && strings.ContainsAny(p, "0123456789") && !reLabArch.MatchString(p) && !labCommon(p) {
				l.folders = append(l.folders, p)
			}
		}
	}
}

// url takes what follows the scheme: user, host, port and path.
func (l *labHostList) url(scheme, rest string) {
	rest = strings.ReplaceAll(reLabNewl.ReplaceAllString(rest, ""), `\`, "") // s\.example is how some hide a name
	at, path, _ := strings.Cut(rest, "/")
	if i := strings.LastIndexByte(at, '@'); i >= 0 {
		at = at[i+1:]
	}
	host, port, _ := strings.Cut(at, ":")
	if scheme = strings.ToLower(scheme); scheme == "http" && port == "80" || scheme == "https" && port == "443" {
		port = ""
	}
	l.add(host, port, "/"+path)
}

// labHosts finds the servers a script fetches from. A link nobody fetches is not one.
func labHosts(text string) labHostList {
	var l labHostList
	text = reLabLookup.ReplaceAllString(text, "")
	for _, m := range reLabMaster.FindAllStringSubmatch(text, -1) {
		l.add(m[1], m[2], "")
	}
	for _, m := range reLabDevTCP.FindAllStringSubmatch(text, -1) {
		l.add(m[1], m[2], "")
	}
	if !reLabGets.MatchString(text) {
		return l
	}
	for _, m := range reLabURL.FindAllStringSubmatch(text, -1) {
		l.url(m[1], m[2])
	}
	for _, m := range reLabBare.FindAllStringSubmatch(text, -1) {
		out := false
		for _, w := range strings.Fields(m[1]) {
			switch {
			case out || w[0] == '-' || strings.Contains(w, "://"):
			case strings.Contains(w, "/") && w[0] != '/' && w[0] != '.':
				l.url("http", strings.Trim(w, `"'()`))
			default:
				if host, _, _ := strings.Cut(w, ":"); strings.Count(host, ".") == 3 {
					l.url("http", w) // a bare address
				}
			}
			out = w == "-o" || w == "-O" || w == "-H" || w == "-A" || w == "-U"
		}
	}
	for _, m := range reLabFTP.FindAllStringSubmatch(text, -1) {
		for _, w := range strings.Fields(m[1]) {
			if _, err := netip.ParseAddr(w); err == nil {
				l.add(w, "", "")
			}
		}
	}
	return l
}

// labBriefOf reads the steps of a script, and what the operator decoded of them.
func labBriefOf(steps []string, dec []labLayer) labBrief {
	b := labBrief{Tags: make([]string, len(steps)), Hosts: []labHost{}, facts: labFacts{has: map[string]bool{}}}
	has, note, tidy := b.facts.has, false, false
	var all strings.Builder
	for i, step := range steps {
		text := labPeelAuto(cutChars(step, labTextMax))
		for _, d := range dec {
			if d.Step == i && d.Text != "" {
				text += "\n" + d.Text
			}
		}
		all.WriteString(text + "\n")
		tag := labRule(step)
		if tag == "other" {
			tag = labRule(text)
		}
		if tag == "other" && reLabGlue.MatchString(step) {
			tag = ""
		}
		if b.Tags[i] = tag; tag == "other" {
			b.Unknown++
		}
		for id, re := range labFactRe {
			has[id] = has[id] || re.MatchString(text)
		}
		has["recon"] = has["recon"] || tag == "recon" || reLabWhich.MatchString(step)
		tidy = tidy || tag == "delete"
		has["mine"] = has["mine"] || species[minerIdx()].Re.MatchString(text) && !reLabRival.MatchString(step)
		note = note || strings.HasPrefix(step, "ransom")
		if m := reLabDrop.FindStringSubmatch(step); m != nil && len(b.Drops) < 3 {
			if p := cutChars(reLabOddPath.ReplaceAllString(m[1], ""), labFileMax); p != "" && !slices.Contains(b.Drops, p) {
				b.Drops = append(b.Drops, p)
			}
		}
		for _, m := range reLabKey.FindAllStringSubmatch(text, -1) {
			h := fnv.New64a()
			h.Write([]byte(m[1]))
			b.marks = append(b.marks, fmt.Sprintf("key:%x", h.Sum64()))
		}
	}
	text := all.String()
	for _, m := range reLabEvery.FindAllStringSubmatch(text, -1) {
		n, _ := strconv.Atoi(m[2])
		n = max(n, 1)
		if b.facts.lo == 0 || n < b.facts.lo {
			b.facts.lo = n
		}
		b.facts.hi = max(b.facts.hi, n)
	}
	has["ransom"] = note && !has["timer"] && reLabMoney.MatchString(text)
	hosts := labHosts(text)
	if hosts.all != nil {
		b.Hosts = hosts.all
	}
	has["download"] = len(hosts.all) > 0 && !has["replica"]
	if len(labPath(b.facts)) == 0 {
		has["tidy"] = tidy
	}
	b.facts.script = reLabToShell.MatchString(text)
	for _, h := range hosts.all {
		if !h.Shared {
			b.marks = append(b.marks, "host:"+h.Host)
		}
		b.facts.script = b.facts.script || slices.ContainsFunc(h.Files, reLabIsText.MatchString)
	}
	for _, f := range hosts.folders {
		b.marks = append(b.marks, "folder:"+f)
	}
	slices.Sort(b.marks)
	b.marks = slices.Compact(b.marks)
	return b
}

// labJoin puts together what several scripts of the same hands do.
func labJoin(all ...labFacts) labFacts {
	if len(all) == 1 {
		return all[0]
	}
	out := labFacts{has: map[string]bool{}}
	for _, f := range all {
		for id, yes := range f.has {
			out.has[id] = out.has[id] || yes
		}
		out.script = out.script || f.script
		if f.lo > 0 && (out.lo == 0 || f.lo < out.lo) {
			out.lo = f.lo
		}
		out.hi = max(out.hi, f.hi)
	}
	delete(out.has, "tidy")
	return out
}

func (f labFacts) strong() bool {
	return slices.ContainsFunc(labFactList, func(x labFact) bool { return x.strong && f.has[x.id] })
}

// labPath is where the script got to, phase by phase.
func labPath(f labFacts) []string {
	out := []string{}
	for _, p := range []string{"look", "bring", "stay", "hide", "profit"} {
		if slices.ContainsFunc(labFactList, func(x labFact) bool { return x.phase == p && f.has[x.id] }) {
			out = append(out, p)
		}
	}
	return out
}

// labSay is one sentence for the whole script: the four most telling things.
func labSay(f labFacts) string {
	var parts []string
	for _, x := range labFactList {
		if !f.has[x.id] || len(parts) == 4 {
			continue
		}
		say := x.say
		switch x.id {
		case "download":
			if f.script {
				say = "downloads a script"
			}
		case "timer":
			if f.has["download"] {
				say = "sets a timer to fetch it again"
			}
			switch {
			case f.lo == 0:
			case f.lo != f.hi:
				say += fmt.Sprintf(" every %d to %d minutes", f.lo, f.hi)
			case f.lo == 1:
				say += " every minute"
			default:
				say += fmt.Sprintf(" every %d minutes", f.lo)
			}
		}
		parts = append(parts, say)
	}
	if len(parts) == 0 {
		return "No known move: read the commands to know more."
	}
	say := parts[0]
	if n := len(parts) - 1; n > 0 {
		say = strings.Join(parts[:n], ", ") + " and " + parts[n]
	}
	return strings.ToUpper(say[:1]) + say[1:] + "."
}
