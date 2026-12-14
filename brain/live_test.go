package main

import (
	"encoding/json"
	"strconv"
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

func TestLiveOnPublicPageMasked(t *testing.T) {
	b, h := routeBrain(t, "")
	b.cfg.Public = true
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1"}}`)
	pub := do(h, "GET", "/public/api/state", "").Body.String()
	if strings.Contains(pub, "198.51.100.7") || !strings.Contains(pub, `"live":[{`) || !strings.Contains(pub, "198.51.x.x") {
		t.Fatalf("the public page must see the fake shell, masked: %.300s", pub)
	}
	if priv := do(h, "GET", "/api/state", basicPW).Body.String(); !strings.Contains(priv, "198.51.100.7") {
		t.Fatalf("the private state must carry the full ip: %.300s", priv)
	}
}

func pubEvents(ch chan []byte, kind string) []string {
	var out []string
	for {
		select {
		case m := <-ch:
			if strings.HasPrefix(string(m), "event: "+kind+"\n") {
				out = append(out, string(m))
			}
		default:
			return out
		}
	}
}

func TestPublicLiveStreamThrottled(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	b.pubLiveEvery = 50 * time.Millisecond
	ch := make(chan []byte, 64)
	b.mu.Lock()
	b.publicClients[ch] = true
	b.mu.Unlock()
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1"}}`)
	for i := 1; i <= 10; i++ {
		b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Interaction","ID":"s1","Command":"echo cmd` + strconv.Itoa(i) + `","CommandOutput":"ok"}}`)
	}
	time.Sleep(20 * time.Millisecond)
	first := pubEvents(ch, "live")
	if len(first) != 1 {
		t.Fatalf("want 1 public live message at once, got %d", len(first))
	}
	time.Sleep(100 * time.Millisecond)
	rest := pubEvents(ch, "live")
	if len(rest) != 1 || !strings.Contains(rest[0], "echo cmd10") {
		t.Fatalf("want 1 more message with the last command, got %d: %v", len(rest), rest)
	}
	for _, m := range append(first, rest...) {
		if strings.Contains(m, "198.51.100.7") {
			t.Fatalf("full ip on the public stream: %s", m)
		}
	}
}

func TestPublicReplayEvent(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	ch := make(chan []byte, 64)
	b.mu.Lock()
	b.publicClients[ch] = true
	b.mu.Unlock()
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1"}}`)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Interaction","ID":"s1","Command":"uname -a","CommandOutput":"Linux"}}`)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"End","ID":"s1"}}`)
	r := pubEvents(ch, "replay")
	if len(r) != 1 || strings.Contains(r[0], "198.51.100.7") || !strings.Contains(r[0], "uname -a") {
		t.Fatalf("public replay: %v", r)
	}
}

func TestLiveSessionWithoutCommandsHasEmptyList(t *testing.T) {
	b := testBrain(t)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"198.51.100.7","Status":"Start","ID":"s1"}}`)
	b.mu.Lock()
	j, _ := json.Marshal(b.liveView())
	b.mu.Unlock()
	if !strings.Contains(string(j), `"cmds":[]`) {
		t.Fatalf("a session with no commands yet must send an empty list, not null: %s", j)
	}
}
