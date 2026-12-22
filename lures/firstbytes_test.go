package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestDescribeFirstBytes(t *testing.T) {
	for in, want := range map[string]string{
		"":                               "",
		"USER root\r\nPASS x\r\n":        "USER root",
		"GET / HTTP/1.1\r\nHost: x\r\n":  "GET / HTTP/1.1",
		"\x16\x03\x01\x02\x00\x01rnd":    "TLS hello",
		"\x03\x00\x00\x13\x0e\xe0":       "hex 03 00 00 13 0e e0",
		"\r\n\r\n":                       "hex 0d 0a 0d 0a",
		strings.Repeat("\x01", 40) + "a": "hex" + strings.Repeat(" 01", 16),
	} {
		if got := describeFirst([]byte(in)); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// send writes raw bytes to a decoy, reads whatever it says and hangs up.
func sendRaw(t *testing.T, conn func(net.Conn), raw string) {
	t.Helper()
	cli, srv := net.Pipe()
	done := make(chan struct{})
	go func() { conn(srv); close(done) }()
	go func() {
		b := make([]byte, 512)
		for {
			if _, err := cli.Read(b); err != nil {
				return
			}
		}
	}()
	cli.SetWriteDeadline(time.Now().Add(3 * time.Second))
	cli.Write([]byte(raw))
	cli.Close()
	<-done
}

func TestFirstBytesAreLoggedOnce(t *testing.T) {
	for _, c := range []struct {
		trap string
		conn func(net.Conn)
	}{{"pop3", pop3Conn}, {"imap", imapConn}, {"adb", adbConn}} {
		logs := captureLog(t)
		sendRaw(t, c.conn, "\x16\x03\x01\x02\x00\x01\x00")
		sendRaw(t, c.conn, "GET / HTTP/1.1\r\nHost: decoy.example\r\n\r\n")
		out := logs()
		if strings.Count(out, `"action":"first"`) != 2 || !strings.Contains(out, "TLS hello") || !strings.Contains(out, "GET / HTTP/1.1") || !strings.Contains(out, `"trap":"`+c.trap+`"`) {
			t.Errorf("%s:\n%s", c.trap, out)
		}
		logs = captureLog(t)
		sendRaw(t, c.conn, "")
		if out := logs(); strings.Contains(out, `"action":"first"`) {
			t.Errorf("%s: nothing sent, nothing to log:\n%s", c.trap, out)
		}
	}
}
