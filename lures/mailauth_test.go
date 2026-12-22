package main

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// mailDoorFor starts a test with an empty gate that lets in at attempt n.
func mailDoorFor(t *testing.T, n string) {
	t.Helper()
	t.Setenv("SHELL_ADMIT_AFTER", n)
	oldDoor, oldTries, oldWait := mailDoor, mailTries, mailRefuseWait
	mailDoor, mailTries, mailRefuseWait = newMailGate(), &counter{m: map[string]int{}}, 0
	t.Cleanup(func() { mailDoor, mailTries, mailRefuseWait = oldDoor, oldTries, oldWait })
}

func TestMailGateLetsInTheThirdAttempt(t *testing.T) {
	g, t0 := newMailGate(), time.Unix(1766000000, 0)
	for i, p := range []string{"a", "b"} {
		if g.try(3, "198.51.100.1", "root", p, t0) {
			t.Fatalf("attempt %d let in", i+1)
		}
	}
	if !g.try(3, "198.51.100.1", "root", "c", t0) {
		t.Fatal("the third attempt gets in")
	}
	if !g.try(3, "198.51.100.1", "root", "c", t0) {
		t.Fatal("the password that worked keeps working")
	}
	if g.try(3, "198.51.100.1", "root", "d", t0) || g.try(3, "198.51.100.1", "info", "c", t0) {
		t.Fatal("only the login that worked works: a server where all do is a decoy")
	}
	if g.try(3, "198.51.100.1", "root", "e", t0.Add(3*time.Hour)) {
		t.Fatal("after an hour of quiet the count starts again")
	}
}

func TestMailGateCountsAPasswordAcrossAddresses(t *testing.T) {
	g, t0 := newMailGate(), time.Unix(1766000000, 0)
	g.try(3, "198.51.100.1", "a", "same", t0)
	g.try(3, "198.51.100.2", "b", "same", t0)
	if !g.try(3, "198.51.100.3", "c", "same", t0) {
		t.Fatal("a botnet's third try of one password gets in")
	}
	if g.try(0, "198.51.100.4", "c", "same", t0) {
		t.Fatal("0 never lets in")
	}
	if g.try(1, "198.51.100.5", "c", "", t0) {
		t.Fatal("an empty password never gets in")
	}
}

func TestPOP3RefusesBeforeItAccepts(t *testing.T) {
	mailDoorFor(t, "3")
	logs := captureLog(t)
	session(t, pop3Conn, [][2]string{
		{"STAT", "-ERR"}, {"LIST", "-ERR"}, {"UIDL", "-ERR"}, {"RETR 1", "-ERR"}, {"DELE 1", "-ERR"},
		{"USER info", "+OK"}, {"PASS one", "-ERR [AUTH] Authentication failed."},
		{"USER info", "+OK"}, {"PASS two", "-ERR [AUTH]"},
		{"USER info", "+OK"}, {"PASS three", "+OK Logged in."},
		{"STAT", "+OK 2 "}, {"TOP 1 0", "+OK|Subject: Cron|."}, {"QUIT", "+OK"},
	})
	out := logs()
	for _, want := range []string{"info / one (try 1, refused)", "info / two (try 2, refused)", "info / three (try 3)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, `"action":"dele"`) {
		t.Fatalf("a refused DELE deletes nothing:\n%s", out)
	}
}

func TestIMAPRefusesBeforeItAccepts(t *testing.T) {
	mailDoorFor(t, "3")
	logs := captureLog(t)
	plain := base64.StdEncoding.EncodeToString([]byte("\x00info\x00two"))
	b := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	session(t, imapConn, [][2]string{
		{"a SELECT INBOX", "a BAD"},
		{"b LOGIN info one", "b NO [AUTHENTICATIONFAILED] Authentication failed."},
		{"c AUTHENTICATE PLAIN " + plain, "c NO [AUTHENTICATIONFAILED]"},
		{"d AUTHENTICATE LOGIN", "+ VXNlcm5hbWU6"}, {b("info"), "+ UGFzc3dvcmQ6"}, {b("three"), "d OK"},
		{"e SELECT INBOX", "e OK"}, {"f LOGOUT", "f OK"},
	})
	out := logs()
	for _, want := range []string{"info / one (try 1, refused)", "info / two (try 2, refused)", "info / three (try 3)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q in\n%s", want, out)
		}
	}
}

func TestSMTPRefusesBeforeItAccepts(t *testing.T) {
	mailDoorFor(t, "2")
	logs := captureLog(t)
	plain := func(p string) string { return base64.StdEncoding.EncodeToString([]byte("\x00info\x00" + p)) }
	session(t, smtpConn, [][2]string{
		{"AUTH PLAIN " + plain("one"), "535 5.7.8"},
		{"AUTH PLAIN " + plain("two"), "235"},
		{"QUIT", "221"},
	})
	if out := logs(); !strings.Contains(out, "info / one (try 1, refused)") || !strings.Contains(out, "info / two (try 2)") {
		t.Fatalf("log:\n%s", out)
	}
}
