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
	reKey = regexp.MustCompile(`AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|xox[abeprs]-[\w-]{10,}`)
	// a Telegram bot token, cut short too, and a Discord webhook: whoever reads one owns the bot
	reBotToken = regexp.MustCompile(`(?i)\b((?:bot)?)\d{6,12}(?::|%3A)(?:AA[\w-]{8,}|[\w-]{30,})|/webhooks/\d{10,}/[\w-]{20,}`)
	// a 40-character AWS secret: base64 can start or end with / or +, where \b does not hold
	reSecret40 = regexp.MustCompile(`(^|[^A-Za-z0-9/+])[A-Za-z0-9/+]{40}($|[^A-Za-z0-9/+])`)
	reDLTarget = regexp.MustCompile(`(?i)^(?:[a-z]+://)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/\S*)?$`)
	reCmdSep   = regexp.MustCompile(`&&|\|\||[;|&\n]`)
	reQuoting  = regexp.MustCompile("[\"'`()]")
)

// maskKeys hides API keys, bot tokens and AWS secrets.
func maskKeys(s string) string {
	s = reKey.ReplaceAllString(s, "[key]")
	s = reBotToken.ReplaceAllString(s, "${1}[key]")
	for i := 0; i < 2; i++ { // twice: two secrets side by side share the character between them
		s = reSecret40.ReplaceAllString(s, "${1}[key]${2}")
	}
	return s
}

// hideHosts replaces each host or link, longest first and ignoring case, with [link].
func hideHosts(s string, hosts []string) string {
	hs := append([]string(nil), hosts...)
	sort.Slice(hs, func(i, j int) bool { return len(hs[i]) > len(hs[j]) })
	for _, h := range hs {
		if h != "" {
			s = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(h)).ReplaceAllString(s, "[link]")
		}
	}
	return s
}

var downloaders = map[string]bool{"wget": true, "curl": true, "tftp": true, "ftpget": true}

// downloadHosts lists what download commands fetch from: each target argument whole and
// its host alone, so the host can be hidden in the output too. A download command counts
// wherever it appears in the text (after sudo, nohup, a prompt, inside quotes or sh -c, in
// a script the bot printed), because bots wrap their droppers in every way.
func downloadHosts(text string) []string {
	var out []string
	for _, seg := range reCmdSep.Split(reQuoting.ReplaceAllString(text, " "), -1) {
		in := false
		for _, a := range strings.Fields(seg) {
			if downloaders[strings.ToLower(path.Base(a))] {
				in = true
				continue
			}
			if !in || strings.HasPrefix(a, "-") {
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
	s = hideHosts(s, hosts)
	s = maskKeys(s)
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
		h := downloadHosts(x.Cmd + "\n" + x.Out) // a printed script can name hosts too
		out[i] = Cmd{Cmd: maskShellText(x.Cmd, h, 120), Out: maskShellText(x.Out, h, 300), Host: x.Host}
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
