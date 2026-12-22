package main

import (
	"testing"
	"time"
)

// A scanner fingerprinting the Redis port is reconnaissance: no commands, no ban.
func TestRedisProbeIsRecon(t *testing.T) {
	b := testBrain(t)
	b.cfg.LureBan = true
	ip := "198.51.100.20"
	for _, d := range []string{"HTTP: OPTIONS / HTTP/1.0", "RTSP: OPTIONS / RTSP/1.0", "RDP", "binary"} {
		b.onLure(lureLine(ip, "redis", "connect", ""))
		b.onLure(lureLine(ip, "redis", "probe", d))
	}
	time.Sleep(80 * time.Millisecond)
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles[ip]
	if p.Species != "recon" {
		t.Fatalf("species %q, want recon", p.Species)
	}
	if p.Cmds != 0 || len(p.Sample) != 0 {
		t.Fatalf("probes counted as commands: %d %v", p.Cmds, p.Sample)
	}
	if b.wk.Bans != 0 {
		t.Fatalf("a probe banned the scanner: %d", b.wk.Bans)
	}
}

func TestRedisCommandsStillCount(t *testing.T) {
	b := testBrain(t)
	ip := "198.51.100.21"
	b.onLure(lureLine(ip, "redis", "cmd", "HGETALL invoices:last"))
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.S.Profiles[ip]; p.Cmds != 1 || len(p.Sample) != 1 {
		t.Fatalf("a real command was dropped: %d %v", p.Cmds, p.Sample)
	}
}
