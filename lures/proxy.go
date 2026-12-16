package main

import (
	"bufio"
	"net"
	"strings"
)

// proxySource reads a PROXY protocol v1 line, if the connection opened with
// one, and returns the address it names. Only a local peer is believed: that
// is the fake shell passing on its attacker (its `redis-cli` reaches this
// decoy over 127.0.0.1). From anyone else the line is left for the protocol
// to answer, like the real service would.
func proxySource(br *bufio.Reader, peer string) string {
	if ip := net.ParseIP(peer); ip == nil || !ip.IsLoopback() {
		return peer
	}
	head, err := br.Peek(6)
	if err != nil || string(head) != "PROXY " {
		return peer
	}
	line, err := br.ReadString('\n')
	if err != nil {
		return peer
	}
	f := strings.Fields(line)
	if len(f) >= 3 && (f[1] == "TCP4" || f[1] == "TCP6") && net.ParseIP(f[2]) != nil {
		return f[2]
	}
	return peer
}
