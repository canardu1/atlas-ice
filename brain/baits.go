package main

import (
	"regexp"
	"strings"
)

// The baits hidden inside other traps: files in the fake shell and on the fake
// web site. Each kind gets its own dashboard tile, so a wallet grab does not
// disappear inside "AI shell" or "Bait files". Plain rules on what the attacker
// typed or asked for, like the intents.

// reSessions: a logged-in Telegram Desktop profile, and a modem's text messages.
var reSessions = regexp.MustCompile(`(?i)TelegramDesktop|\btdata\b|\bkey_datas\b|D877F783D5D3EF8C|/var/spool/sms\b|\bsmsd\.(log|conf)|/dev/ttyGSM`)

type baitDef struct {
	id, label string
	re        *regexp.Regexp
}

// In tile order. One command can touch more than one kind.
var baitDefs = []baitDef{
	{"wallet", "the Bitcoin wallet", regexp.MustCompile(`(?i)\.bitcoin\b|wallet\.dat|wallet_password|bitcoin-cli|\belectrum\b|seed[_ ]?words`)},
	{"sessions", "the Telegram session and the SMS codes", reSessions},
	{"cloudkeys", "the cloud keys", regexp.MustCompile(`(?i)\.aws/|\baws\s+(s3|sts|iam|ec2|configure|secretsmanager)\b|AWS_(SECRET|ACCESS)_|AKIA[0-9A-Z]{12}`)},
	{"aikeyfiles", "the AI keys", regexp.MustCompile(`(?i)sk-ant-|sk-or-v1|sk-proj-|\bgsk_|\bxai-|AIza|OPENAI_API_KEY|ANTHROPIC_API_KEY|DEEPSEEK_API_KEY|GEMINI_API_KEY|HF_TOKEN|\.ollama\b|ai_keys|api_keys`)},
	{"gittokens", "the Git tokens", regexp.MustCompile(`(?i)\.git-credentials|\.git/config|\bghp_|github_pat_|GITHUB_TOKEN|\.huggingface|\.config/gh/|HF_TOKEN`)},
	{"envcfg", "the .env and config files", regexp.MustCompile(`(?i)(^|[\s/'"=])\.env(\.[a-z]+)?\b|wp-config|DB_PASSWORD|DATABASE_URL|\.my\.cnf|\.pgpass|debian\.cnf`)},
	{"sshkeys", "the SSH keys and passwords", regexp.MustCompile(`(?i)id_(rsa|ed25519|ecdsa|dsa)\b|/etc/g?shadow\b|\.ssh/(known_hosts|config)\b|bank_credentials`)},
	{"custdata", "the customer data", regexp.MustCompile(`(?i)customers\.csv|\.sql\b|/srv/invoices|/srv/backups|vip_clients|\bmysqldump\b|\bpg_dump\b|\bselect\b.+\bfrom\b|information_schema`)},
}

// reBaitRead: the command reads, copies or dumps, rather than just looking around.
var reBaitRead = regexp.MustCompile(`(?i)(^|[\s;&|(])(cat|less|more|head|tail|strings|xxd|hexdump|od|base64|cp|scp|rsync|tar|zip|gzip|grep|egrep|sz|mysqldump|pg_dump|mysql|select|dumpwallet|dumpprivkey)\b`)

type baitHit struct {
	id   string
	big  bool
	what string
}

// baitsIn lists the bait kinds one shell command touches.
func baitsIn(cmd string) []baitHit {
	var out []baitHit
	big := reBaitRead.MatchString(cmd)
	for _, d := range baitDefs {
		if d.re.MatchString(cmd) {
			big := big
			if d.id == "sessions" {
				big = takesSessions(cmd)
			}
			out = append(out, baitHit{d.id, big, d.label})
		}
	}
	return out
}

// takesSessions: one command of the line both reads and names the files. The
// line `ls tdata; cat /proc/cpuinfo` only looks. After a cd into the folder the
// names are short, so the folder counts for the commands that follow.
func takesSessions(line string) bool {
	in := false
	for _, c := range reCmdSep.Split(line, -1) {
		here := reSessions.MatchString(c)
		if (here || in) && reBaitRead.MatchString(c) {
			return true
		}
		if f := strings.Fields(c); len(f) > 0 && f[0] == "cd" {
			in = here
		}
	}
	return false
}

// webBaitTile picks the tile for a file taken from the fake web site
// ("/.aws/credentials on host"). Anything unknown counts as a config file.
func webBaitTile(detail string) string {
	p, _, _ := strings.Cut(detail, " on ")
	for _, d := range baitDefs {
		if d.re.MatchString(p) {
			return d.id
		}
	}
	return "envcfg"
}

// shellBaits counts a shell command on the bait tiles it touches. Under b.mu.
func (b *brain) shellBaits(ip, cmd string) {
	for _, h := range baitsIn(cmd) {
		b.decoy(h.id, h.big, 0, ip, h.what+": "+cmd)
		if h.big {
			if h.id == "sessions" {
				b.profile(ip).Tags["sessions"] = true
			}
			b.event(2, ip, "went for "+h.what+" in the shell")
		}
	}
}
