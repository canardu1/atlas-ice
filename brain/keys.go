package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"sort"
	"strings"
	"time"
)

// plantedKey is one SSH public key an attacker wrote into authorized_keys
// (from the fake shell, or Redis's "SET x '\n\nssh-rsa …\n\n'" trick).
type plantedKey struct{ Algo, FP, Comment string }

// reSSHKey finds a public key line. The comment after the blob is the
// attacker's own label (crews reuse it: the long-known "mdrfckr" one).
var reSSHKey = regexp.MustCompile(`\b(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[ \t]+([A-Za-z0-9+/]{40,}={0,3})(?:[ \t]+([A-Za-z0-9@._:+=-]{1,64}))?`)

const (
	capWeekKeys   = 200
	capWeekKeyIPs = 1000
)

// plantedKeys returns the whole, well-formed public keys in s, each with the
// fingerprint ssh-keygen -lf prints for it. A blob that does not decode to a
// complete key of its own type (a log line cut it short) is skipped: a
// fingerprint of half a key would match nothing anyone else has.
func plantedKeys(s string) []plantedKey {
	var out []plantedKey
	for _, m := range reSSHKey.FindAllStringSubmatch(s, -1) {
		raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(m[2], "="))
		if err != nil || !wholeKey(m[1], raw) {
			continue
		}
		sum := sha256.Sum256(raw)
		out = append(out, plantedKey{Algo: m[1], FP: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), Comment: m[3]})
	}
	return out
}

// wholeKey checks the SSH wire format: length-prefixed fields that use up
// the blob exactly, the first naming the key type.
func wholeKey(algo string, raw []byte) bool {
	n := 0
	for len(raw) > 0 {
		if len(raw) < 4 {
			return false
		}
		l := binary.BigEndian.Uint32(raw)
		if uint64(l) > uint64(len(raw)-4) {
			return false
		}
		if n == 0 && string(raw[4:4+l]) != algo {
			return false
		}
		raw = raw[4+l:]
		n++
	}
	return n >= 2
}

// KeyWeek is one planted key over the week, by fingerprint.
type KeyWeek struct {
	Algo    string          `json:"algo"`
	Comment string          `json:"comment,omitempty"`
	Times   int             `json:"times"`
	IPs     map[string]bool `json:"ips"`
	First   time.Time       `json:"first"`
	Last    time.Time       `json:"last"`
}

// key counts one plant of k by ip.
func (w *Week) key(k plantedKey, ip string, now time.Time) {
	kw := w.Keys[k.FP]
	if kw == nil {
		if len(w.Keys) >= capWeekKeys {
			return
		}
		kw = &KeyWeek{Algo: k.Algo, IPs: map[string]bool{}, First: now}
		w.Keys[k.FP] = kw
	}
	if kw.Comment == "" && k.Comment != "" {
		kw.Comment = k.Comment
	}
	kw.Times++
	kw.Last = now
	addCap(kw.IPs, ip, capWeekKeyIPs)
}

// keysIn counts every key planted and every renamed downloader in text
// (a shell command, a lure write).
func (b *brain) keysIn(ip, text string) {
	now := time.Now().UTC()
	keys, aliases := plantedKeys(text), renamedDownloaders(text)
	for _, k := range keys {
		b.wk.key(k, ip, now)
	}
	for _, a := range aliases {
		b.wk.sample("dlalias", a.String())
	}
	if len(keys)+len(aliases) > 0 {
		g := b.game()
		g.Keys += len(keys)
		g.Aliases += len(aliases)
		b.gameDirty = true
		b.checkAchievements()
	}
}

// keyCounts maps fingerprint to times planted, for the novelty tracking.
func keyCounts(w *Week) map[string]int {
	m := map[string]int{}
	for fp, k := range w.Keys {
		m[fp] = k.Times
	}
	return m
}

// topKeys orders the week's keys by times planted, then fingerprint.
func topKeys(w *Week, n int) []string {
	fps := make([]string, 0, len(w.Keys))
	for fp := range w.Keys {
		fps = append(fps, fp)
	}
	sort.Slice(fps, func(i, j int) bool {
		a, b := w.Keys[fps[i]], w.Keys[fps[j]]
		if a.Times != b.Times {
			return a.Times > b.Times
		}
		return fps[i] < fps[j]
	})
	if len(fps) > n {
		fps = fps[:n]
	}
	return fps
}
