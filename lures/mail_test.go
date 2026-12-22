package main

import (
	"bufio"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"
)

// session drives one protocol dialogue over an in-memory connection. Each
// script pair is a client line ("" = send nothing) and the reply prefixes to
// see, in order; multi-line and untagged replies between them are skipped.
func session(t *testing.T, conn func(net.Conn), script [][2]string) []string {
	t.Helper()
	cli, srv := net.Pipe()
	done := make(chan struct{})
	go func() { conn(srv); close(done) }()
	defer cli.Close()
	cli.SetReadDeadline(time.Now().Add(30 * time.Second))
	// net.Pipe is unbuffered: drain the server side from a goroutine into a
	// channel, or a chatty greeting deadlocks the next client write.
	lines := make(chan string, 64)
	go func() {
		r := bufio.NewReader(cli)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				close(lines)
				return
			}
			lines <- strings.TrimRight(l, "\r\n")
		}
	}()
	var got []string
	expect := func(prefix string) {
		for l := range lines {
			got = append(got, l)
			if strings.HasPrefix(l, prefix) {
				return
			}
		}
		t.Fatalf("connection closed; want prefix %q (all: %v)", prefix, got)
	}
	expect("") // banner
	for _, step := range script {
		if step[0] != "" {
			cli.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := cli.Write([]byte(step[0] + "\r\n")); err != nil {
				t.Fatal(err)
			}
		}
		for _, prefix := range strings.Split(step[1], "|") {
			if prefix == "" {
				continue
			}
			expect(prefix)
		}
	}
	return got
}

func TestSMTPDialogue(t *testing.T) {
	mailDoorFor(t, "1")
	logs := captureLog(t)
	got := session(t, smtpConn, [][2]string{
		{"EHLO bot.example", "250-" + MachineFQDN},
		{"AUTH LOGIN", "334 VXNlcm5hbWU6"},
		{base64.StdEncoding.EncodeToString([]byte("backup")), "334 UGFzc3dvcmQ6"},
		{base64.StdEncoding.EncodeToString([]byte("hunter2")), "235"},
		{"MAIL FROM:<spammer@evil.example>", "250"},
		{"RCPT TO:<victim@other.example>", "250"},
		{"DATA", "354"},
		{"From: spammer@evil.example\r\nTo: victim@other.example\r\nSubject: cheap pills\r\n\r\nbuy now\r\n.", "250"},
		{"QUIT", "221"},
	})
	if got[0] != "220 "+MachineFQDN+" ESMTP Postfix (Ubuntu)" {
		t.Fatalf("banner %q", got[0])
	}
	out := logs()
	for _, want := range []string{
		`"trap":"smtp"`, `"action":"connect"`,
		`"action":"login"`, `backup / hunter2 (try 1)`,
		`"action":"relay"`, "spammer@evil.example", "victim@other.example",
		"cheap pills",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q in\n%s", want, out)
		}
	}
}

func TestSMTPLocalIsNotRelay(t *testing.T) {
	mailDoorFor(t, "1")
	logs := captureLog(t)
	session(t, smtpConn, [][2]string{
		// AUTH LOGIN with the b64 user inline: no username prompt
		{"AUTH LOGIN " + base64.StdEncoding.EncodeToString([]byte("backup")), "334 UGFzc3dvcmQ6"},
		{base64.StdEncoding.EncodeToString([]byte("x")), "235"},
		{"MAIL FROM:<a@b.example>", "250"},
		{"RCPT TO:<backup@" + MachineFQDN + ">", "250"},
		{"DATA", "354"},
		{"Subject: hi\r\n\r\nbody\r\n.", "250"},
		{"QUIT", "221"},
	})
	out := logs()
	if !strings.Contains(out, `"action":"accept"`) || strings.Contains(out, `"action":"relay"`) {
		t.Fatalf("local delivery must log accept, not relay:\n%s", out)
	}
}

// The decoy accepts every submission in memory and forwards nothing:
// DATA ends with a queue ack, no outbound connection, no second log trap.
func TestSMTPNeverRelays(t *testing.T) {
	logs := captureLog(t)
	session(t, smtpConn, [][2]string{
		{"MAIL FROM:<a@b.example>", "250"},
		{"RCPT TO:<user@gmail.com>", "250"},
		{"DATA", "354"},
		{"Subject: spam\r\n\r\npayload\r\n.", "250"},
		{"RSET", "250"},
		{"QUIT", "221"},
	})
	out := logs()
	if !strings.Contains(out, `"action":"relay"`) {
		t.Fatalf("external RCPT not flagged as relay:\n%s", out)
	}
	if strings.Contains(out, `"trap":"mta"`) || strings.Contains(out, "sent") {
		t.Fatalf("something left the honeypot:\n%s", out)
	}
}

func TestPOP3Dialogue(t *testing.T) {
	mailDoorFor(t, "1")
	logs := captureLog(t)
	session(t, pop3Conn, [][2]string{
		{"CAPA", "+OK|."},
		{"USER backup", "+OK"},
		{"PASS s3cret", "+OK Logged in."},
		{"LIST", "+OK 2 messages:|."},
		{"RETR 1", "+OK|Subject: Cron|."},
		{"QUIT", "+OK"},
	})
	out := logs()
	for _, want := range []string{`"trap":"pop3"`, `"action":"login"`, "backup / s3cret"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q in\n%s", want, out)
		}
	}
}

func TestIMAPDialogue(t *testing.T) {
	mailDoorFor(t, "1")
	logs := captureLog(t)
	session(t, imapConn, [][2]string{
		{`a LOGIN "backup" "hunter2"`, "a OK"},
		{"b SELECT INBOX", "b OK"},
		{`c LIST "" *`, "c OK"},
		{"d FETCH 1 RFC822", "d OK"},
		{"e LOGOUT", "e OK"},
	})
	out := logs()
	for _, want := range []string{`"trap":"imap"`, `"action":"login"`, "backup / hunter2", `"action":"fetch"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q in\n%s", want, out)
		}
	}
}
