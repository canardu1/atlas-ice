package main

// Public view of the fake shell: the live sessions and the last replay, cleaned on the
// server so that a visitor of the public page never receives a full IP, a download link
// or host, an email address or a key (a canary key shown publicly would fire real alarms).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"sort"
	"strings"
)

var (
	reKey      = regexp.MustCompile(`AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|\b[A-Za-z0-9/+]{40}\b`)
	reDLTarget = regexp.MustCompile(`(?i)^(?:[a-z]+://)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/\S*)?$`)
	reCmdSep   = regexp.MustCompile(`&&|\|\||[;|\n]`)
)

var downloaders = map[string]bool{"wget": true, "curl": true, "tftp": true, "ftpget": true}

// downloadHosts lists what download commands fetch from: each target argument whole and
// its host alone, so the host can be hidden in the output too.
func downloadHosts(cmd string) []string {
	var out []string
	for _, seg := range reCmdSep.Split(cmd, -1) {
		f := strings.Fields(seg)
		if len(f) > 1 && (f[0] == "$" || strings.HasSuffix(f[0], "#")) { // a shell prompt, as in the feed
			f = f[1:]
		}
		if len(f) > 1 && path.Base(f[0]) == "busybox" {
			f = f[1:]
		}
		if len(f) < 2 || !downloaders[path.Base(f[0])] {
			continue
		}
		for _, a := range f[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if m := reDLTarget.FindStringSubmatch(a); m != nil {
				out = append(out, a, m[1])
			}
		}
	}
	return out
}

// maskShellText hides links, the given hosts, keys, emails and IPs, then cuts the text
// to n runes keeping its line breaks.
func maskShellText(s string, hosts []string, n int) string {
	s = reURL.ReplaceAllString(s, "[link]")
	hs := append([]string(nil), hosts...)
	sort.Slice(hs, func(i, j int) bool { return len(hs[i]) > len(hs[j]) }) // longest first
	for _, h := range hs {
		if h != "" {
			s = strings.ReplaceAll(s, h, "[link]")
		}
	}
	s = reKey.ReplaceAllString(s, "[key]")
	s = reEmail.ReplaceAllString(s, "[email]")
	s = reIPv4.ReplaceAllString(s, "$1.$2.x.x")
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return s
}

func publicCmds(c []Cmd) []Cmd {
	out := make([]Cmd, len(c))
	for i, x := range c {
		h := downloadHosts(x.Cmd)
		out[i] = Cmd{Cmd: maskShellText(x.Cmd, h, 120), Out: maskShellText(x.Out, h, 300)}
	}
	return out
}

// publicID hides a session id (one-off ids carry the IP) behind a keyed hash.
func (b *brain) publicID(id string) string {
	m := hmac.New(sha256.New, b.pubKey)
	m.Write([]byte(id))
	return hex.EncodeToString(m.Sum(nil))[:12]
}

// publicLiveView is liveView for the public page. Call with b.mu held.
func (b *brain) publicLiveView() []LiveSession {
	l := b.liveView()
	for i := range l {
		l[i].ID, l[i].IP, l[i].Client, l[i].Cmds = b.publicID(l[i].ID), maskIP(l[i].IP), "", publicCmds(l[i].Cmds)
	}
	return l
}

// publicReplay is the last session's commands for the public page. Call with b.mu held.
func (b *brain) publicReplay() []Cmd { return publicCmds(b.S.Replay) }
