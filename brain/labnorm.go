package main

// The lab (lab.go) compares what attackers type by shape: the command without
// the parts that change from one victim to the next. Plain rules, no LLM: free,
// repeatable, and attacker text cannot talk its way past them.

import (
	"regexp"
	"strings"
)

var (
	reLabEchoPW = regexp.MustCompile(`(\becho\s+(?:-[a-zA-Z]+\s+)*)(?:"[^"]*"|'[^']*'|\S+?)(\s*\|\s*(?:sudo\s+)?(?:/usr/s?bin/)?(?:ch)?passwd\b)`)
	reLabMasked = regexp.MustCompile(`[^\s:"']{0,4}…`)
	reLabSCP    = regexp.MustCompile(`(\bscp\s+-\w*t\w*\s+["']?)([^\s"']+/)([^\s"'/]+)`)
	reLabTemp   = regexp.MustCompile(`((?:/tmp|/var/tmp|/dev/shm)/)([\w-]+)`)
	reLabIP     = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b`)
	reLabBlob   = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)
	reLabHex    = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
	reLabNum    = regexp.MustCompile(`\d+`)
	reLabToken  = regexp.MustCompile(`<[A-Z]+>|[\w./$-]+|[|&;>]+`)
	reLabWrap   = regexp.MustCompile(`(?s)^(?:nohup\s+)?(?:/bin/|/usr/bin/)?(?:ba|da)?sh\s+-c\s+(?:'([^']*)'|"([^"]*)")\s*(?:\d?>\S+\s*|&\s*)*$`)
	// asking a public service for one's own address is looking around, not a download
	reLabLookup = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|;&]*\b(?:ipinfo\.io|ifconfig\.(?:me|co)|icanhazip\.com|api\.ipify\.org|ip-api\.com|checkip\.amazonaws\.com)\S*`)
	reLabActs   = regexp.MustCompile(`(?i)\b(?:wget|curl|tftp|ftpget|lwp-download)\b|\bchmod\b|crontab|/cron|authorized_keys|\bchpasswd\b|\|\s*passwd\b|\bpasswd\s*<<|\buseradd\b|\badduser\b|\busermod\b|\bpkill\b|\bkillall\b|\bkill -|\bperl\b|\bpython[\d.]*\b|\bnohup\b|\bslaveof\b|\|\s*(?:ba|da)?sh\b|\bchroot\b|\bnsenter\b|\bscp -\w*t|\brm -\w*[rf]|\bbase\S* -d|\biptables\b|\bsystemctl\b|\brc\.local\b|@(?:hourly|daily|reboot)|\bHISTFILE\b|\bhistory -c`)
	reLabAction = regexp.MustCompile(`^(?:ransom|module|delete|exploit|upload|heist)\b`)
	reLabCloser = regexp.MustCompile(`^(?:done|fi|esac|\}|\))$`)
	reLabEscape = regexp.MustCompile(`^docker create .*\((?:.*)(?:mounts|privileged|host pid)`)
)

// labRandom says a file name looks made up for one victim: letters of both
// cases and nothing else, or long with a digit in it.
func labRandom(s string) bool {
	low, up, dig := false, false, false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			low = true
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= '0' && r <= '9':
			dig = true
		default:
			return false
		}
	}
	return (low && up && len(s) >= 6 && len(s) <= 12) || (dig && low && len(s) >= 16)
}

// labNorm is the shape of a command: addresses, numbers, keys, passwords and
// made-up file names become placeholders.
func labNorm(cmd string) string {
	c := strings.Join(maskSetPWLines(strings.Split(cmd, "\n")), "\n")
	c = reLabEchoPW.ReplaceAllString(c, `${1}<PASS>${2}`)
	c = reLabMasked.ReplaceAllString(c, "<PASS>")
	c = reLabSCP.ReplaceAllStringFunc(c, func(m string) string {
		p := reLabSCP.FindStringSubmatch(m)
		if labRandom(p[3]) {
			return p[1] + p[2] + "<RAND>"
		}
		return m
	})
	c = reLabTemp.ReplaceAllStringFunc(c, func(m string) string {
		p := reLabTemp.FindStringSubmatch(m)
		if labRandom(p[2]) {
			return p[1] + "<RAND>"
		}
		return m
	})
	c = reLabIP.ReplaceAllString(c, "<IP>")
	c = reLabBlob.ReplaceAllString(c, "<BLOB>")
	c = reLabHex.ReplaceAllStringFunc(c, func(m string) string {
		if strings.ContainsAny(m, "0123456789") {
			return "<HEX>"
		}
		return m
	})
	c = reLabNum.ReplaceAllString(c, "<N>")
	return strings.Join(strings.Fields(c), " ")
}

func labTokens(shape string) map[string]bool {
	out := map[string]bool{}
	for _, t := range reLabToken.FindAllString(shape, -1) {
		out[t] = true
	}
	return out
}

// labSim is how much two commands share: 1 the same pieces, 0 none.
func labSim(a, b map[string]bool) float64 {
	n := 0
	for t := range a {
		if b[t] {
			n++
		}
	}
	if u := len(a) + len(b) - n; u > 0 {
		return float64(n) / float64(u)
	}
	return 0
}

// labActs says a command does something: it downloads, runs, stays, hides or
// destroys. The rest only looks around, and is never a find by itself.
func labActs(trap, shape string) bool {
	switch trap {
	case "ssh", "telnet":
	default:
		if reLabAction.MatchString(shape) || reLabEscape.MatchString(shape) {
			return true
		}
	}
	return reLabActs.MatchString(reLabLookup.ReplaceAllString(shape, ""))
}

// labStrong says a shape is specific enough to recognise a strain by.
func labStrong(shape string) bool { return len(labTokens(shape)) >= 4 }

// labSteps splits a script where one command ends and the next begins. An
// unclosed quote keeps the rest together: better one long step than a wrong cut.
func labSteps(cmd string) []string {
	if m := reLabWrap.FindStringSubmatch(strings.TrimSpace(cmd)); m != nil {
		return labSteps(m[1] + m[2])
	}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		switch {
		case s == "":
		case len(out) > 0 && reLabCloser.MatchString(s): // nothing to say about a lone "done"
			out[len(out)-1] += "; " + s
		default:
			out = append(out, s)
		}
	}
	quote, from := byte(0), 0
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '\n' || c == ';':
			add(cmd[from:i])
			from = i + 1
		case (c == '&' || c == '|') && i+1 < len(cmd) && cmd[i+1] == c:
			add(cmd[from:i])
			i++
			from = i + 1
		}
	}
	add(cmd[from:])
	return out
}

// labTech is one thing a step can do, tied to its MITRE ATT&CK technique.
type labTech struct {
	ID    string         `json:"id"`
	Name  string         `json:"name"`
	Phase string         `json:"phase"`
	Mitre string         `json:"mitre,omitempty"`
	Re    *regexp.Regexp `json:"-"` // what the built-in rules look for: shown only after a verdict
}

// The most telling first: a step gets the first technique that matches.
var labTechs = []labTech{
	{"escape", "Escape the container", "bring", "T1611", regexp.MustCompile(`(?i)\bchroot\s+/(?:mnt|host)|\bnsenter\b|\((?:.*)(?:mounts|privileged|host pid)`)},
	{"sshkey", "SSH key", "stay", "T1098.004", regexp.MustCompile(`(?i)authorized_keys|\bssh-(?:rsa|ed25519)\s`)},
	{"lockout", "Lock others out", "stay", "T1531", regexp.MustCompile(`(?i)\bchpasswd\b|\|\s*passwd\b|\bpasswd\s+\w|\bpasswd\s*<<|\busermod\b.*-p\b`)},
	{"cron", "Cron job", "stay", "T1053.003", regexp.MustCompile(`(?i)crontab|/cron|@(?:hourly|daily|reboot)|\*(?:/\d+)? \* \* \*`)},
	{"history", "Clear history", "hide", "T1070.003", regexp.MustCompile(`(?i)\bHIST(?:FILE|SIZE|FILESIZE)\b|\bhistory -\w*[cw]|set \+o history|\.bash_history`)},
	{"obfuscate", "Obfuscation", "hide", "T1027", regexp.MustCompile(`(?i)\bbase(?:64|32) (?:-d|--decode)|\bxxd -r|(?:\\x[0-9a-f]{2}){4}|\beval\b`)},
	{"mine", "Use the hardware", "profit", "T1496", species[minerIdx()].Re},
	{"creds", "Credentials in files", "look", "T1552.001", regexp.MustCompile(`(?i)DB_PASS|MYSQL_|DATABASE_URL|wp-config|\.env\b|/etc/shadow|id_rsa|\.aws/|\.git-credentials|password`)},
	{"download", "Download", "bring", "T1105", regexp.MustCompile(`(?i)\b(?:wget|tftp|ftpget|lwp-download|scp)\b|\bcurl\b`)},
	{"delete", "Delete files", "hide", "T1070.004", regexp.MustCompile(`\brm\s+-\w*[rf]|\bshred\b|\bunlink\b`)},
	{"kill", "Stop other programs", "hide", "T1489", regexp.MustCompile(`(?i)\b(?:pkill|killall|pidof)\b|\bkill\s+-`)},
	{"firewall", "Firewall", "hide", "T1562.004", regexp.MustCompile(`(?i)\biptables\b|\bufw\b|\bsetenforce\b`)},
	{"unlock", "Unlock files", "hide", "T1222.002", regexp.MustCompile(`(?i)\b(?:chattr|lockr)\b`)},
	{"wipe", "Destroy data", "hide", "T1485", regexp.MustCompile(`(?i)^(?:delete|flush)`)},
	{"wallet", "Empty the wallet", "profit", "T1657", regexp.MustCompile(`^heist\b`)},
	{"run", "Run in a shell", "bring", "T1059.004", regexp.MustCompile(`(?i)^(?:do\s+|then\s+)?(?:nohup\s+)?(?:/\S+/)?(?:sh|bash|dash|perl|python[\d.]*)\s|^(?:do\s+|then\s+)?(?:nohup\s+)?\.?/\S+|\|\s*(?:ba|da)?sh\b|\bchmod\b|\bsource\s`)},
	{"hidden", "Hidden files", "hide", "T1564.001", regexp.MustCompile(`/\.[a-zA-Z0-9]`)},
	{"recon", "System discovery", "look", "T1082", regexp.MustCompile(`(?i)^\s*(?:/bin/(?:\./)?)?(?:uname|id|whoami|nproc|free|lscpu|lspci|uptime|w|hostname|ifconfig|ip\s+a|df|ps|top|lsb_release|nvidia-smi|ls)\b|/proc/|/etc/os-release|/sys/class/dmi`)},
	{"other", "Something else", "other", "", nil},
}

func minerIdx() int {
	for i, s := range species {
		if s.ID == "miner" {
			return i
		}
	}
	return 0
}

// labRule is what the built-in rules make of a step.
func labRule(step string) string {
	for _, t := range labTechs {
		if t.Re != nil && t.Re.MatchString(step) {
			return t.ID
		}
	}
	return "other"
}
