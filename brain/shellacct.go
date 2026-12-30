package main

// ATLAS//ICE: reads the fake shell's persisted account state
// (shell-accounts.json, written by the beelzebub fork in ATLAS_STATE_DIR).
// Passwords and authorized_keys an attacker plants inside the shell land
// there byte-accurately — including the heredoc bodies and interactive
// passwd flows that command-line parsing can only guess at.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"
)

type shellAcctFile struct {
	Users map[string]struct {
		PW      string `json:"pw"`   // sha256 hex of the plaintext it set
		PWHash  string `json:"ph"`   // literal hash from usermod -p
		SetBy   string `json:"by"`   // attacker IP that changed it
		SetAt   int64  `json:"at"`   // unix seconds
		Keys    string `json:"keys"` // ~/.ssh/authorized_keys content
		KeysDel bool   `json:"kd"`
	} `json:"users"`
}

func shellAcctPath() string {
	if d := strings.TrimSpace(os.Getenv("ATLAS_STATE_DIR")); d != "" {
		return d + "/shell-accounts.json"
	}
	return "/var/lib/atlas-ice/shell-accounts.json"
}

// shellAccountsTick folds newly-set shell passwords and planted keys into the
// profiles of the IPs that set them. Family keys derived here digest exactly
// like learnSetPW does on the command-parse path, so the two agree.
func (b *brain) shellAccountsTick() {
	f, err := os.ReadFile(shellAcctPath())
	if err != nil {
		return // no shell running, or nothing set yet
	}
	var af shellAcctFile
	if json.Unmarshal(f, &af) != nil {
		return // mid-write; next tick gets a whole file
	}
	if b.acctSeen == nil {
		b.acctSeen = map[string]int64{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for user, a := range af.Users {
		if a.SetBy == "" || b.brkWasTest(a.SetBy, time.Unix(a.SetAt, 0)) {
			continue
		}
		stamp := user + "|" + a.SetBy
		if b.acctSeen[stamp] >= a.SetAt || a.SetAt == 0 {
			continue
		}
		p := b.profile(clean(a.SetBy))
		// passwords: file stores the digest for passwd/chpasswd (key it
		// directly), the literal hash for usermod -p (digest it like
		// learnSetPW does on the command path)
		if a.PW != "" {
			entry := user + "=" + a.PW
			if !slices.Contains(p.SetPWD, entry) {
				p.SetPWD = addUnique(p.SetPWD, entry, 16)
			}
			mask := user + "=sha256:" + a.PW[:4] + "…"
			if !slices.Contains(p.SetPW, mask) {
				p.SetPW = addUnique(p.SetPW, mask, 16)
				p.beat(now, "set a password on "+user+" ("+mask+")")
			}
		}
		if a.PWHash != "" {
			sum := sha256.Sum256([]byte(a.PWHash))
			entry := user + "=" + hex.EncodeToString(sum[:])
			if !slices.Contains(p.SetPWD, entry) {
				p.SetPWD = addUnique(p.SetPWD, entry, 16)
			}
			mask := user + "=" + a.PWHash
			if len(mask) > 40 {
				mask = mask[:40] + "…"
			}
			if !slices.Contains(p.SetPW, mask) {
				p.SetPW = addUnique(p.SetPW, mask, 16)
				p.beat(now, "set a password hash on "+user+" ("+cut(mask, 40)+")")
			}
		}
		// planted authorized_keys: fingerprint every real-looking key line
		for _, l := range strings.Split(a.Keys, "\n") {
			for _, k := range plantedKeys(l) {
				fp := k.Algo + " " + k.FP
				if !slices.Contains(p.Keys, fp) {
					p.Keys = addUnique(p.Keys, fp, 12)
					p.beat(now, "planted an SSH key ("+fp+")")
				}
			}
		}
		b.acctSeen[stamp] = a.SetAt
	}
}
