package main

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// redisTalk sends inline commands to one connection and returns the raw reply to each.
func redisTalk(t *testing.T, cmds ...string) []string {
	t.Helper()
	srv, cli := net.Pipe()
	go redisConn(srv)
	defer cli.Close()
	br := bufio.NewReader(cli)
	var out []string
	for _, c := range cmds {
		cli.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := cli.Write([]byte(c + "\r\n")); err != nil {
			t.Fatal(err)
		}
		out = append(out, readReply(t, br))
	}
	return out
}

// readReply reads one RESP reply whole (simple, error, integer, bulk or flat array of bulks).
func readReply(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	switch line[0] {
	case '$':
		if strings.HasPrefix(line, "$-1") {
			return line
		}
		body, _ := br.ReadString('\n')
		return line + body
	case '*':
		var n int
		for _, ch := range strings.TrimSpace(line[1:]) {
			n = n*10 + int(ch-'0')
		}
		s := line
		for i := 0; i < n; i++ {
			s += readReply(t, br)
		}
		return s
	}
	return line
}

func TestRedisUnknownCommandLikeRealRedis(t *testing.T) {
	logged := captureLog(t)
	r := redisTalk(t, "NONEXISTENT", "foo bar baz", "PING")
	if r[0] != "-ERR unknown command `NONEXISTENT`, with args beginning with: \r\n" {
		t.Fatalf("%q", r[0])
	}
	if r[1] != "-ERR unknown command `foo`, with args beginning with: `bar`, `baz`, \r\n" {
		t.Fatalf("%q", r[1])
	}
	if r[2] != "+PONG\r\n" {
		t.Fatalf("%q", r[2])
	}
	if !strings.Contains(logged(), "NONEXISTENT") {
		t.Fatal("unknown commands are still logged")
	}
}

func TestRedisAuthWithoutPassword(t *testing.T) {
	r := redisTalk(t, "AUTH hunter2", "AUTH default hunter2", "AUTH admin hunter2", "AUTH")
	want := []string{
		"-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?\r\n",
		"+OK\r\n",
		"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
		"-ERR wrong number of arguments for 'auth' command\r\n",
	}
	for i := range want {
		if r[i] != want[i] {
			t.Fatalf("%d: %q", i, r[i])
		}
	}
}

func TestRedisConfigGetAnswersWhatWasAsked(t *testing.T) {
	r := redisTalk(t, "CONFIG GET dbfilename", "CONFIG GET nosuchthing", "CONFIG SET dir /var/spool/cron", "CONFIG GET dir")
	if r[0] != "*2\r\n$10\r\ndbfilename\r\n$8\r\ndump.rdb\r\n" {
		t.Fatalf("%q", r[0])
	}
	if r[1] != "*0\r\n" {
		t.Fatalf("%q", r[1])
	}
	if r[2] != "+OK\r\n" || r[3] != "*2\r\n$3\r\ndir\r\n$15\r\n/var/spool/cron\r\n" {
		t.Fatalf("%q %q", r[2], r[3])
	}
}
