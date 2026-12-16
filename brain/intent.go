package main

import "regexp"

// What an attacker was after, read from the commands it typed in the fake shell.
// Unlike the species (one per card, for the game), an attacker can have several goals.
// Plain rules, no LLM: free, instant, and attacker text never reaches a model.

type intentDef struct {
	ID, Label string
	Re        *regexp.Regexp
}

// Most serious first: lists of goals keep this order.
var intents = []intentDef{
	{"data", "Customer data", regexp.MustCompile(`(?i)\bselect\b.+\bfrom\b|\bmysqldump\b|\bpg_dump\b|information_schema|\bshow\s+(databases|tables)\b|\bdescribe\s+\w|/srv/invoices|vip_clients`)},
	{"aikeys", "AI API keys", regexp.MustCompile(`(?i)sk-ant-|sk-or-v1|sk-proj-|\bgsk_|\bxai-|AIza|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|openrouter|huggingface|HF_TOKEN|\.ollama\b`)},
	{"dbcreds", "Database credentials", regexp.MustCompile(`(?i)DB_PASSWORD|DB_USER|DATABASE_URL|MYSQL_(PASSWORD|USER|ROOT)|POSTGRES_PASSWORD|\.my\.cnf|wp-config\.php|\.pgpass|debian\.cnf`)},
	{"syspass", "System passwords and SSH keys", regexp.MustCompile(`(?i)/etc/shadow|/etc/passwd|id_rsa|id_ed25519|\.ssh/|\.aws/|\.git-credentials|bank_credentials|wallet\.dat|\.bash_history`)},
	{"persist", "Persistence", speciesByID("squatter").Re},
	{"payload", "Download and run", speciesByID("dropper").Re},
	{"miner", "Crypto mining", speciesByID("miner").Re},
	{"botnet", "Botnet", speciesByID("botnet").Re},
	{"tracks", "Covering tracks", speciesByID("eraser").Re},
	{"recon", "Reconnaissance", regexp.MustCompile(`(?i)^\s*(uname|id|whoami|nproc|free|lscpu|uptime|w|hostname|ifconfig|ip\s+a|df|ps|top|lsb_release)\b|/proc/(cpuinfo|meminfo|version|uptime|loadavg)|/etc/(os-release|debian_version|issue)\b|/sys/class/dmi|osrelease`)},
	// looking for a honeypot before doing anything: known honeypot names and install
	// paths, and the default homes of Cowrie's fake filesystem (richard, phil)
	{"hpcheck", "Checking for a honeypot", regexp.MustCompile(`(?i)\b(cowrie|kippo|dionaea|honeypots?|honeyd|honeytrap|beelzebub|sshesame|opencanary|glastopf|conpot|heralding|kojoney)\b|/home/(richard|phil)\b`)},
}

// intentsIn lists the goals one command shows.
func intentsIn(cmd string) []string {
	var out []string
	for _, d := range intents {
		if d.Re.MatchString(cmd) {
			out = append(out, d.ID)
		}
	}
	return out
}

// addIntents merges goals into a list, keeping the order of intents.
func addIntents(have []string, more ...string) []string {
	set := map[string]bool{}
	for _, id := range have {
		set[id] = true
	}
	for _, id := range more {
		set[id] = true
	}
	out := []string{}
	for _, d := range intents {
		if set[d.ID] {
			out = append(out, d.ID)
		}
	}
	return out
}

// intentsOf lists the goals a list of commands shows, most serious first.
func intentsOf(cmds []string) []string {
	var all []string
	for _, c := range cmds {
		all = append(all, intentsIn(c)...)
	}
	return addIntents(nil, all...)
}

func intentsOfCmds(cmds []Cmd) []string {
	s := make([]string, len(cmds))
	for i, c := range cmds {
		s[i] = c.Cmd
	}
	return intentsOf(s)
}

func intentLabels(ids []string) []string {
	out := []string{}
	for _, id := range ids {
		for _, d := range intents {
			if d.ID == id {
				out = append(out, d.Label)
			}
		}
	}
	return out
}

const capIntentIPs = 5000 // attackers counted per goal and week

func (w *Week) intent(id, ip string) {
	m := w.IntentIPs[id]
	if m == nil {
		m = map[string]bool{}
		w.IntentIPs[id] = m
	}
	if len(m) < capIntentIPs {
		m[ip] = true
	}
}
