package main

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRedisTakesTheAttackerFromALocalProxyLine(t *testing.T) {
	logged := captureLog(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			redisConn(c)
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("PROXY TCP4 203.0.113.9 127.0.0.1 0 6379\r\n*1\r\n$4\r\nPING\r\n"))
	if l, _ := bufio.NewReader(c).ReadString('\n'); l != "+PONG\r\n" {
		t.Fatalf("got %q", l)
	}
	if !strings.Contains(logged(), "203.0.113.9") || strings.Contains(logged(), "127.0.0.1") {
		t.Fatalf("log: %q", logged())
	}
}

func TestProxyLineIgnoredFromOutside(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("PROXY TCP4 203.0.113.9 127.0.0.1 0 6379\r\nPING\r\n"))
	if ip := proxySource(br, "198.51.100.7"); ip != "198.51.100.7" {
		t.Fatalf("a remote peer chose its own address: %q", ip)
	}
	if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "PROXY") {
		t.Fatal("the line from outside was swallowed")
	}
}

func TestProxyLineNeedsAValidAddress(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("PROXY TCP4 not-an-ip 127.0.0.1 0 6379\r\nPING\r\n"))
	if ip := proxySource(br, "127.0.0.1"); ip != "127.0.0.1" {
		t.Fatalf("got %q", ip)
	}
}
