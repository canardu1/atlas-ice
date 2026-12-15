package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func shellJSON(proto, status, id, cmd, out string) string {
	j, _ := json.Marshal(map[string]any{"event": map[string]string{
		"Protocol": proto, "SourceIp": "5.5.5.5", "Status": status, "ID": id,
		"Command": cmd, "CommandOutput": out,
	}})
	return string(j)
}

func TestKeepOutCutsAtLineBoundary(t *testing.T) {
	b := testBrain(t)
	b.cfg.OutMax, b.cfg.SessionOutMax = 100, 1000
	out := strings.Repeat("a line of output\n", 20) // 340 bytes
	used := 0
	got, trunc := b.keepOut(out, &used)
	if !trunc {
		t.Fatal("an over-limit output is not flagged as cut")
	}
	if len(got) > 100 {
		t.Fatalf("kept %d bytes over the 100 limit", len(got))
	}
	if !strings.HasSuffix(got, "a line of output") {
		t.Fatalf("the cut did not stop at a line boundary: %q", got[len(got)-20:])
	}
	if used != len(got) {
		t.Fatalf("used %d, kept %d", used, len(got))
	}
}

func TestKeepOutSingleLongLine(t *testing.T) {
	b := testBrain(t)
	b.cfg.OutMax, b.cfg.SessionOutMax = 100, 1000
	used := 0
	got, trunc := b.keepOut(strings.Repeat("x", 500), &used)
	if !trunc || len(got) != 100 {
		t.Fatalf("one long line must be cut at the limit: len %d trunc %v", len(got), trunc)
	}
}

func TestKeepOutSessionBudget(t *testing.T) {
	b := testBrain(t)
	b.cfg.OutMax, b.cfg.SessionOutMax = 1024, 1500
	used := 0
	one := strings.Repeat("row\n", 250) // 1000 bytes
	got, trunc := b.keepOut(one, &used)
	if trunc || len(got) != 1000 {
		t.Fatalf("first output should fit: len %d trunc %v", len(got), trunc)
	}
	got, trunc = b.keepOut(one, &used)
	if !trunc || len(got) >= 1000 {
		t.Fatalf("only %d left of the budget: len %d trunc %v", 500, len(got), trunc)
	}
	got, trunc = b.keepOut(one, &used)
	if !trunc || got != "" {
		t.Fatalf("budget spent: nothing should be kept, got %q trunc %v", got, trunc)
	}
}

func TestLongShellOutputArrivesWhole(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	b.onShell(shellJSON("SSH", "Start", "s1", "", ""))
	out := strings.Repeat("root       123  0.0  0.1 123456  7890 ?        Ss   08:14   0:00 /usr/bin/some-daemon --flag\n", 140) // ~13KB
	b.onShell(shellJSON("SSH", "Interaction", "s1", "ps -ef", out))
	lv := b.liveView()
	if len(lv) != 1 || len(lv[0].Cmds) != 1 {
		t.Fatalf("live view: %+v", lv)
	}
	got := lv[0].Cmds[0]
	if got.Out != out {
		t.Fatalf("a %d-byte output must reach the dashboard whole, got %d", len(out), len(got.Out))
	}
	if got.Trunc {
		t.Fatal("a whole output flagged as cut")
	}
}

func TestShellOutputOverLimitFlagged(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	out := strings.Repeat("a very long output line that keeps going\n", 4000) // ~164KB > 128KB
	b.onShell(shellJSON("SSH", "Start", "s1", "", ""))
	b.onShell(shellJSON("SSH", "Interaction", "s1", "ps -ef", out))
	got := b.liveView()[0].Cmds[0]
	if !got.Trunc {
		t.Fatal("an output over OUT_MAX is not marked as cut")
	}
	if len(got.Out) > b.outMax() {
		t.Fatalf("kept %d bytes over OUT_MAX %d", len(got.Out), b.outMax())
	}
	if strings.Contains(got.Out, "going\na very long") && !strings.HasSuffix(got.Out, "going") {
		t.Fatalf("cut mid-line: %q", got.Out[len(got.Out)-40:])
	}
}

func TestSessionOutputCapLeavesMarker(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	b.cfg.OutMax, b.cfg.SessionOutMax = 1024, 1100
	b.onShell(shellJSON("SSH", "Start", "s1", "", ""))
	b.onShell(shellJSON("SSH", "Interaction", "s1", "ps", strings.Repeat("r\n", 500)))
	b.onShell(shellJSON("SSH", "Interaction", "s1", "ls", strings.Repeat("r\n", 500)))
	b.onShell(shellJSON("SSH", "Interaction", "s1", "id", "uid=0"))
	cmds := b.liveView()[0].Cmds
	if len(cmds) != 3 {
		t.Fatalf("cmds %d", len(cmds))
	}
	if cmds[2].Out != "" || !cmds[2].Trunc {
		t.Fatalf("past the session cap the output must be empty and flagged: %+v", cmds[2])
	}
}

func TestLiveTotalCountsAllCommands(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	b.onShell(shellJSON("SSH", "Start", "s1", "", ""))
	for i := 0; i < liveCmds+5; i++ {
		b.onShell(shellJSON("SSH", "Interaction", "s1", "ls", "x"))
	}
	lv := b.liveView()
	if len(lv[0].Cmds) != liveCmds || lv[0].Total != liveCmds+5 {
		t.Fatalf("kept %d cmds, total %d: the view must say how many there really were", len(lv[0].Cmds), lv[0].Total)
	}
}

func TestDirectCommandsAlsoKeepWhole(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	out := strings.Repeat("hello line\n", 1000) // ~11KB
	b.onShell(shellJSON("SSH", "Start", "o1", "cat big", out))
	lv := b.liveView()
	if len(lv) != 1 || !lv[0].OneOff || lv[0].Cmds[0].Out != out || lv[0].Cmds[0].Trunc {
		t.Fatalf("one-off long output: %+v", lv[0].Cmds)
	}
}

func TestDossierTranscript(t *testing.T) {
	b := testBrain(t)
	b.cfg.BanAfterCmds = 99
	b.onShell(shellJSON("SSH", "Start", "s1", "", ""))
	b.onShell(shellJSON("SSH", "Interaction", "s1", "uname -a", "Linux x"))
	b.onShell(shellJSON("SSH", "Interaction", "s1", "id", "uid=0"))
	b.profile("5.5.5.5") // the dossier of a live, unprofiled IP is feed-only; give it one
	d := lockedDossier(b, "5.5.5.5")
	tr, _ := d["transcript"].([]Cmd)
	if len(tr) != 2 || tr[0].Cmd != "uname -a" || tr[1].Out != "uid=0" {
		t.Fatalf("transcript: %+v", d["transcript"])
	}
	// after the session ends, its replay keeps the transcript available
	b.onShell(shellJSON("SSH", "End", "s1", "", ""))
	d = lockedDossier(b, "5.5.5.5")
	tr, _ = d["transcript"].([]Cmd)
	if len(tr) != 2 {
		t.Fatalf("the finished session left the transcript: %+v", d["transcript"])
	}
}
