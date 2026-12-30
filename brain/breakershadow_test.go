package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// everything is all the brain would remember, in memory and on disk.
func everything(t *testing.T, b *brain) string {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out strings.Builder
	for _, v := range []any{b.S, b.wk, b.lab, b.cover, b.canary, b.city, b.let, b.thread, b.pushed, b.open, b.seen, b.tl, len(b.sessions), len(b.direct), b.geoQueue} {
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(j)
	}
	filepath.WalkDir(b.cfg.DataDir, func(p string, d fs.DirEntry, _ error) error {
		if d != nil && !d.IsDir() && d.Name() != "breaker.json" {
			raw, _ := os.ReadFile(p)
			out.WriteString(p + string(raw))
		}
		return nil
	})
	return out.String()
}

// feeds are the log readers as main() sets them up.
func feeds(b *brain) map[string]func(string) { return b.readers() }

func brkLine(ip, status, id, cmd string) string {
	return fmt.Sprintf(`{"event":{"Protocol":"SSH","SourceIp":%q,"Status":%q,"ID":%q,"Command":%q,"CommandOutput":"ok"}}`, ip, status, id, cmd)
}

func TestBreakerVisitsStayOutOfTheRealData(t *testing.T) {
	lines := map[string][]string{
		"tarpit": {"ACCEPT host=@@ port=4242 fd=4", "CLOSE host=@@ port=4242 time=75.0 bytes=100"},
		"shell": {
			`{"event":{"Protocol":"SSH","SourceIp":"@@","Status":"Stateless","User":"root","Password":"hunter2"}}`,
			brkLine("@@", "Start", "o1", "wget http://example.com/a.sh"),
			brkLine("@@", "Start", "s1", ""), brkLine("@@", "Interaction", "s1", "uname -a"), brkLine("", "End", "s1", ""),
			`{"event":{"Protocol":"MCP","SourceIp":"@@","Command":"server-shell|{}"}}`,
		},
		"lures": {`{"t":"2026-12-30T10:00:00Z","trap":"redis","ip":"@@","action":"payload","detail":"SET x"}`,
			`{"t":"2026-12-30T10:00:00Z","trap":"docker","ip":"@@","action":"create","detail":"alpine"}`},
		"galah": {strings.ReplaceAll(galahHit, "8.8.4.4", "@@")},
		"gopot": {`{"level":"info","msg":"x","src_ip":"@@","method":"GET","path":"/.env","duration":"3s"}`,
			`{"level":"info","msg":"x","src_addr":"@@:4000","type":"ftp","command":"client_connected"}`},
	}
	for source, ls := range lines {
		for i, l := range ls {
			b, _ := linkedBrain(t, time.Now())
			read := feeds(b)[source]
			before := everything(t, b)
			if strings.Contains(l, `"End"`) {
				read(brkLine(tester, "Start", "s1", ""))
			}
			read(strings.ReplaceAll(l, "@@", tester))
			time.Sleep(5 * time.Millisecond) // bans run on their own
			if everything(t, b) != before {
				t.Errorf("%s line %d: the test reached the real data", source, i)
			}
			if strings.Contains(l, `"End"`) {
				continue
			}
			read(strings.ReplaceAll(l, "@@", stranger))
			if everything(t, b) == before {
				t.Errorf("%s line %d: a real visitor was lost", source, i)
			}
		}
	}
}

func bans(b *brain) []brkBan {
	time.Sleep(20 * time.Millisecond)
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]brkBan(nil), b.brkBans...)
}

func TestBreakerNeverBans(t *testing.T) {
	b := newBrain(config{DataDir: t.TempDir(), BanAfterCmds: 6, LureBan: true, BanOnSessionEnd: true, Allow: []string{tester}})
	b.refreshAllow() // the owner's own address is often on the never-ban list: the test must not notice
	now := time.Now()
	b.brkPair(b.brkNewCode(now), now)
	b.brkLink(tester, now)
	read := feeds(b)["shell"]
	read(brkLine(tester, "Start", "s1", ""))
	for i := 0; i < 5; i++ {
		read(brkLine(tester, "Interaction", "s1", "id"))
	}
	if got := bans(b); len(got) != 0 {
		t.Fatalf("too early: %+v", got)
	}
	for i := 0; i < 5; i++ {
		read(brkLine(tester, "Interaction", "s1", "id"))
	}
	got := bans(b)
	if len(got) != 1 || got[0].Trap != "ssh" || !strings.Contains(got[0].Reason, "commands in the fake shell") {
		t.Fatalf("%+v", got)
	}
	if len(b.pushed) != 0 {
		t.Fatal("a real ban")
	}
	b.banTrap(tester, "something else", "redis") // whatever way it comes
	if len(b.pushed) != 0 || b.manualBan(tester, "", "") == nil {
		t.Fatal("a linked address was banned")
	}
}

func TestLateSessionEndDoesNotBan(t *testing.T) {
	b := newBrain(config{DataDir: t.TempDir(), BanAfterCmds: 6, BanOnSessionEnd: true})
	now := time.Now()
	b.brkPair(b.brkNewCode(now), now)
	b.brkLink(tester, now)
	read := feeds(b)["shell"]
	read(brkLine(tester, "Start", "s1", ""))
	read(brkLine(tester, "Interaction", "s1", "id"))
	b.brkEnd("done", now.Add(-90*time.Second))
	read(brkLine(tester, "End", "s1", ""))
	time.Sleep(20 * time.Millisecond)
	if len(b.pushed) != 0 {
		t.Fatal("banned at the end of the test")
	}
}

func TestLinkForgetsWhatWasOpen(t *testing.T) {
	b, now := testBrain(t), time.Now()
	read := feeds(b)
	read["tarpit"]("ACCEPT host=" + tester + " port=1 fd=4")
	read["shell"](brkLine(tester, "Start", "s1", ""))
	b.brkPair(b.brkNewCode(now), now)
	b.brkLink(tester, now)
	if b.nowOpen() != 0 || len(b.sessions) != 0 {
		t.Fatal("their end will never be seen: they would stay open for good")
	}
}

func TestCommandLimitEndsTheRun(t *testing.T) {
	b, _ := linkedBrain(t, time.Now())
	read := feeds(b)["shell"]
	for i := 0; i < brkCmdMax; i++ {
		read(brkLine(tester, "Start", "o", "id"))
	}
	if !b.brkRunning(time.Now()) {
		t.Fatal("ended early")
	}
	read(brkLine(tester, "Start", "o", "id"))
	if b.brk.Why != "commands" {
		t.Fatalf("%q", b.brk.Why)
	}
}

func TestHandshake(t *testing.T) {
	b, now := testBrain(t), time.Now()
	_, nonce, _ := b.brkPair(b.brkNewCode(now), now)
	read, before := feeds(b)["shell"], everything(t, b)
	login := func(ip, user string) {
		read(fmt.Sprintf(`{"event":{"Protocol":"SSH","SourceIp":%q,"Status":"Stateless","User":%q,"Password":"x"}}`, ip, user))
	}
	login(tester, nonce+"k3f9q2zz")
	if !b.brkLinked(tester, now) || len(b.brk.Words) != 1 || b.brk.Words[0] != nonce+"k3f9q2zz" {
		t.Fatalf("%+v", b.brk)
	}
	if everything(t, b) != before {
		t.Fatal("the handshake was counted as an attack")
	}
	login(stranger, nonce) // the start alone proves nothing
	login(stranger, "root")
	if b.brkLinked(stranger, now) {
		t.Fatal("a stranger was linked")
	}
	b.brk.Began = now.Add(-3 * time.Minute)
	login("2001:db8::7", nonce+"k3f9q2zz")
	if b.brkLinked("2001:db8::7", now) {
		t.Fatal("linked after the two minutes")
	}
}

// The service may use 128 MB in all.
func TestShadowIsSmall(t *testing.T) {
	b, _ := linkedBrain(t, time.Now())
	mem := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before, read := mem(), feeds(b)
	for i := 0; i < 4700; i++ {
		if i < brkCmdMax {
			read["shell"](brkLine(tester, "Start", "o", fmt.Sprintf("echo %d; cat /etc/passwd", i)))
		}
		read["lures"](fmt.Sprintf(`{"t":"2026-12-30T10:00:00Z","trap":"redis","ip":%q,"action":"payload","detail":"SET k%d"}`, tester, i))
	}
	after := mem()
	t.Logf("%d KB", (int64(after)-int64(before))>>10)
	if after > before && after-before > 24<<20 {
		t.Fatalf("%d MB", (after-before)>>20)
	}
	if b.shadow == nil {
		t.Fatal("no shadow")
	}
	dir := b.shadow.cfg.DataDir
	b.brkEnd("done", time.Now().Add(-time.Hour))
	b.brkTick(time.Now())
	if b.shadow != nil || fileExists(dir) {
		t.Fatal("the shadow outlived the run")
	}
}
