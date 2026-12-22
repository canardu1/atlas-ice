package main

// The first bytes of a connection: most visitors of ADB, POP3 and IMAP send
// something else than the protocol (TLS, HTTP, a scanner's probe) and leave.
// Without them the log only says that somebody connected.

import (
	"bytes"
	"fmt"
	"net"
	"unicode/utf8"
)

const firstMax = 128

// headConn keeps a copy of the first bytes read from a connection.
type headConn struct {
	net.Conn
	head []byte
}

func (h *headConn) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	if room := firstMax - len(h.head); room > 0 && n > 0 {
		h.head = append(h.head, p[:min(n, room)]...)
	}
	return n, err
}

// describeFirst names what a client opened with: its first line when that is
// text, "TLS hello", or sixteen bytes in hex.
func describeFirst(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 2 && b[0] == 0x16 && b[1] == 3 {
		return "TLS hello"
	}
	line, _, _ := bytes.Cut(b, []byte("\n"))
	line = bytes.TrimSpace(line)
	text := len(line) > 0 && utf8.Valid(line)
	for _, c := range line {
		if c < 0x20 && c != '\t' || c == 0x7f {
			text = false
		}
	}
	if text {
		return string(line)
	}
	return fmt.Sprintf("hex % x", b[:min(len(b), 16)])
}

// logFirst writes down what the client sent first; one that sent nothing
// leaves only its "connect".
func logFirst(trap, ip string, h *headConn) {
	if d := describeFirst(h.head); d != "" {
		L.put(trap, ip, "first", d)
	}
}
