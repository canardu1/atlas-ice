package main

import (
	"strings"
	"testing"
	"time"
)

func TestLiveInteractiveSession(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"5.5.5.5","Status":"Start","ID":"s1","Client":"SSH-2.0-Go"}}`)
	b.onShell(shellLine("Interaction", "uname -a"))
	b.mu.Lock()
	live := b.liveView()
	b.mu.Unlock()
	if len(live) != 1 || live[0].IP != "5.5.5.5" || live[0].OneOff || len(live[0].Cmds) != 1 || live[0].Client != "SSH-2.0-Go" {
		t.Fatalf("live: %+v", live)
	}
	b.onShell(shellLine("End", ""))
	b.mu.Lock()
	defer b.mu.Unlock()
	if n := len(b.liveView()); n != 0 {
		t.Fatalf("%d sessions still live after End", n)
	}
	ri := b.S.ReplayInfo
	if ri == nil || ri.IP != "5.5.5.5" || ri.Cmds != 1 || ri.OneOff || ri.Start == "" || ri.End == "" {
		t.Fatalf("replay info: %+v", ri)
	}
}

func TestLiveOneOffCommands(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	for i, c := range []string{"uname -a", "nproc"} {
		id := "d" + string(rune('0'+i))
		b.onShell(directLine(id, c))
		b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"5.5.5.5","Status":"End","ID":"` + id + `"}}`)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	live := b.liveView()
	if len(live) != 1 || !live[0].OneOff || len(live[0].Cmds) != 2 || live[0].Cmds[1].Cmd != "nproc" || live[0].Cmds[1].Out != "ok" || live[0].Client != "SSH-2.0-Go" {
		t.Fatalf("one-off commands of an IP must show as one live session: %+v", live)
	}
	b.liveTick(time.Now().Add(3 * time.Minute))
	if n := len(b.liveView()); n != 0 {
		t.Fatalf("one-off group still live after 3 quiet minutes: %d", n)
	}
	if ri := b.S.ReplayInfo; ri == nil || !ri.OneOff || ri.Cmds != 2 || len(b.S.Replay) != 2 {
		t.Fatalf("the quiet group becomes the last session: %+v %v", ri, b.S.Replay)
	}
}

func TestLiveNotOnPublicPage(t *testing.T) {
	b, h := routeBrain(t, "")
	b.cfg.Public = true
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"5.5.5.5","Status":"Start","ID":"s1"}}`)
	pub := do(h, "GET", "/public/api/state", "").Body.String()
	if strings.Contains(pub, "5.5.5.5") || strings.Contains(pub, `"live"`) {
		t.Fatalf("the public page must not see the fake shell: %.300s", pub)
	}
	if priv := do(h, "GET", "/api/state", basicPW).Body.String(); !strings.Contains(priv, `"live":[{`) {
		t.Fatalf("the private state must carry the live sessions: %.300s", priv)
	}
}
