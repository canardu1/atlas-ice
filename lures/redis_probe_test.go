package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// redisRaw sends raw bytes over loopback, half-closes like a scanner and waits for the decoy to finish.
func redisRaw(t *testing.T, raw string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { redisConn(srv); close(done) }()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := cli.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	cli.(*net.TCPConn).CloseWrite()
	if _, err := io.Copy(io.Discard, cli); err != nil {
		t.Fatal(err)
	}
	<-done
}

// nmap -sV speaks every protocol but Redis to the port: one probe per connection, no commands.
func TestRedisScannerProbesAreNotCommands(t *testing.T) {
	probes := map[string]struct{ raw, detail string }{
		"http options": {"OPTIONS / HTTP/1.0\r\n\r\n", "HTTP"},
		"http get":     {"GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0\r\n\r\n", "HTTP"},
		"http headers": {"POST /sdk HTTP/1.1\r\nHost: 203.0.113.9:6379\r\nContent-Length: 40\r\nUser-Agent: Mozilla/5.0 (compatible)\r\n\r\n<soap:Envelope>\r\n<soap:Body>\r\nplain words here\r\n", "HTTP"},
		"rtsp":         {"OPTIONS / RTSP/1.0\r\n\r\n", "RTSP"},
		"sip":          {"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/TCP nm;branch=foo\r\nFrom: <sip:nm@nm>;tag=root\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\n\r\n", "SIP"},
		"help":         {"HELP\r\n", "HELP"},
		"rdp":          {"\x03\x00\x00*%\xe0\x00\x00\x00\x00\x00Cookie: mstshash=nmap\r\n\x01\x00\x08\x00\x03\x00\x00\x00\n", "RDP"},
		"tls":          {"\x16\x03\x00\x00S\x01\x00\x00O\x03\x00?G\xd7\xf7\n\xba,\xee\xea\xb2`~\xf3\n", "binary"},
		"tls random":   {"\x16\x03\x00\x00i\x01\x00\x00e\x03\x03U\x1c\xa7\xe4random1random2random3random4\x00\x00\x0c\x00/\x00\n", "binary"},
		"msmq":         {"\x10\x00\x0b\x00LIOR<\x02\x00\x001\x009\x002\x00.\x001\x006\x008\x00\n\x00O\x00S\x00:\x00\n", "binary"},
		"soap":         {"<?xml version=\"1.0\"?>\r\n<se:Envelope>\r\n", "XML"},
	}
	for name, p := range probes {
		t.Run(name, func(t *testing.T) {
			logged := captureLog(t)
			redisRaw(t, p.raw)
			out := logged()
			if n := strings.Count(out, `"action":"probe"`); n != 1 {
				t.Fatalf("want one probe, got %d\n%s", n, out)
			}
			if !strings.Contains(out, `"action":"probe","detail":"`+p.detail) {
				t.Fatalf("want a %s probe, got\n%s", p.detail, out)
			}
			if strings.Contains(out, `"action":"cmd"`) {
				t.Fatalf("a probe was logged as a command\n%s", out)
			}
		})
	}
}

// Real commands keep their own events, typed inline or sent as RESP.
func TestRedisRealCommandsAreNotProbes(t *testing.T) {
	logged := captureLog(t)
	redisRaw(t, "INFO\r\nGET backup:billing\r\nSET crack_back redteam\r\nSET proto HTTP/1.0\r\nCONFIG SET dir /var/spool/cron\r\n"+
		"HGETALL a:b\r\nSLAVEOF 198.51.100.7 6379\r\nNOSUCHCMD x\r\n"+
		"*2\r\n$6\r\nCUSTOM\r\n$3\r\n\x00\x01\x02\r\n")
	out := logged()
	for _, want := range []string{
		`"action":"set","detail":"crack_back redteam"`,
		`"action":"set","detail":"proto HTTP/1.0"`,
		`"action":"config","detail":"dir /var/spool/cron"`,
		`"action":"cmd","detail":"HGETALL a:b"`,
		`"action":"module","detail":"SLAVEOF 198.51.100.7 6379"`,
		`"action":"cmd","detail":"NOSUCHCMD x"`,
		`"action":"cmd","detail":"CUSTOM`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in log", want)
		}
	}
	if strings.Contains(out, `"action":"probe"`) {
		t.Error("a real command was taken for a probe")
	}
	if t.Failed() {
		t.Log(out)
	}
}

// Redis commands smuggled in an HTTP request (SSRF) are still an attack.
func TestRedisCommandsSmuggledInHTTPAreLogged(t *testing.T) {
	logged := captureLog(t)
	redisRaw(t, "POST / HTTP/1.1\r\nHost: 203.0.113.9\r\n\r\nCONFIG SET dir /root/.ssh\r\nSAVE\r\n")
	out := logged()
	for _, want := range []string{`"action":"probe"`, `"action":"config","detail":"dir /root/.ssh"`, `"action":"write","detail":"SAVE"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("want %q, got\n%s", want, out)
		}
	}
}
