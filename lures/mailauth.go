package main

// Who gets into the fake mailbox. A server where the first password works is a
// decoy, and bots check: like the fake shell, SMTP, POP3 and IMAP refuse until
// the n-th attempt of the same address, or the n-th time the same password is
// tried from any address. n is SHELL_ADMIT_AFTER, 0 never lets in. The login
// that worked keeps working for its address, and no other does. Refused
// attempts are logged like the rest, marked "refused".

import (
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mailGateMax   = 10000
	mailGateQuiet = time.Hour
)

var (
	mailDoor       = newMailGate()
	mailRefuseWait = 2 * time.Second // Postfix and Dovecot make a wrong password wait
)

type mailSeen struct {
	n    int
	last time.Time
	good uint64 // the login that got in
}

type mailGate struct {
	mu         sync.Mutex
	ips, words map[uint64]*mailSeen
}

func newMailGate() *mailGate {
	return &mailGate{ips: map[uint64]*mailSeen{}, words: map[uint64]*mailSeen{}}
}

func mailHash(parts ...string) uint64 { // no attacker strings pile up in memory
	h := fnv.New64a()
	h.Write([]byte(strings.Join(parts, "\x00")))
	return h.Sum64() | 1 // never the zero of "nobody got in"
}

func mailSeenAt(m map[uint64]*mailSeen, k uint64, now time.Time) *mailSeen {
	s := m[k]
	if s == nil || now.Sub(s.last) > mailGateQuiet {
		if s == nil && len(m) >= mailGateMax {
			for old, v := range m {
				if now.Sub(v.last) > mailGateQuiet || len(m) >= mailGateMax/2 {
					delete(m, old)
				}
			}
		}
		s = &mailSeen{}
		m[k] = s
	}
	s.n++
	s.last = now
	return s
}

// try counts one attempt and says whether it gets in.
func (g *mailGate) try(n int, ip, user, pass string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	by, word, login := mailSeenAt(g.ips, mailHash(ip), now), mailSeenAt(g.words, mailHash(pass), now), mailHash(user, pass)
	if by.good != 0 {
		return by.good == login
	}
	if n <= 0 || pass == "" || by.n < n && word.n < n {
		return false
	}
	by.good = login
	return true
}

func mailAdmitAfter() int {
	n, err := strconv.Atoi(env("SHELL_ADMIT_AFTER", "3"))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// mailLogin logs one attempt and says whether it gets in; a refusal waits.
func mailLogin(trap, ip, user, pass string) bool {
	ok := mailDoor.try(mailAdmitAfter(), ip, user, pass, time.Now())
	if pass == "" {
		pass = "(empty)"
	}
	note := ""
	if !ok {
		note = ", refused"
	}
	L.put(trap, ip, "login", fmt.Sprintf("%s / %s (try %d%s)", user, pass, mailTries.inc(ip), note))
	if !ok {
		time.Sleep(mailRefuseWait)
	}
	return ok
}

func unb64(s string) string {
	b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return string(b)
}

// saslPlain splits the "authzid NUL user NUL password" of AUTH PLAIN.
func saslPlain(b64 string) (user, pass string, ok bool) {
	p := strings.Split(unb64(b64), "\x00")
	if len(p) != 3 {
		return "", "", false
	}
	return p[1], p[2], true
}
