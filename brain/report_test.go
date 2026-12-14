package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testMeta = reportMeta{Node: "test", Version: "dev", From: mustTime("2026-12-07T00:00:00Z"), To: mustTime("2026-12-14T00:00:00Z")}

func section(md, title string) string {
	i := strings.Index(md, "## "+title)
	if i < 0 {
		return ""
	}
	rest := md[i+3:]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

func TestMdCell(t *testing.T) {
	if got := mdCell("a|b\nc`d"); got != "`a\\|b c'd`" {
		t.Fatalf("got %q", got)
	}
	if got := mdCell("<img src=x>"); got != "`<img src=x>`" {
		t.Fatalf("raw HTML not fenced: %q", got)
	}
	if got := mdCell("  "); got != "" {
		t.Fatalf("empty cell: %q", got)
	}
}

func TestRenderSections(t *testing.T) {
	w := newWeek(mustTime("2026-12-09T10:00:00Z"))
	w.hit("wp", "1.1.1.1", 0)
	md := renderReport(w, nil, Seen{}, nil, testMeta)
	if !strings.HasPrefix(md, "# ATLAS//ICE weekly report — 2026-W50") {
		t.Fatalf("title: %q", strings.SplitN(md, "\n", 2)[0])
	}
	last := -1
	for _, s := range []string{"Summary", "Decoys", "AI shell", "Looked for, not found", "Payloads and downloads", "AI attackers", "Families", "New this week", "All commands"} {
		i := strings.Index(md, "\n## "+s+"\n")
		if i < 0 || i < last {
			t.Fatalf("section %q missing or out of order", s)
		}
		last = i
	}
}

func TestRenderDelta(t *testing.T) {
	cur, prev := newWeek(mustTime("2026-12-09T10:00:00Z")), newWeek(mustTime("2026-12-02T10:00:00Z"))
	cur.Conns, prev.Conns = 150, 100
	line := func(md string) string {
		for _, l := range strings.Split(section(md, "Summary"), "\n") {
			if strings.HasPrefix(l, "| Tarpit connections") {
				return l
			}
		}
		return ""
	}
	if l := line(renderReport(cur, prev, Seen{}, nil, testMeta)); !strings.Contains(l, "+50%") {
		t.Fatalf("got %q", l)
	}
	if l := line(renderReport(cur, nil, Seen{}, nil, testMeta)); !strings.Contains(l, "—") {
		t.Fatalf("got %q", l)
	}
}

func TestRenderNew(t *testing.T) {
	w := newWeek(mustTime("2026-12-09T10:00:00Z"))
	w.cmd("uname -a")
	w.cmd("curl x|sh")
	seen := Seen{seenKey("cmd", "uname -a"): 1}
	sh := section(renderReport(w, nil, seen, nil, testMeta), "AI shell")
	for _, l := range strings.Split(sh, "\n") {
		if strings.Contains(l, "uname -a") && strings.Contains(l, "**new**") {
			t.Fatalf("known command marked new: %q", l)
		}
		if strings.Contains(l, `curl x\|sh`) && !strings.Contains(l, "**new**") {
			t.Fatalf("new command not marked: %q", l)
		}
	}
	if !strings.Contains(sh, `curl x\|sh`) {
		t.Fatal("escaped command missing")
	}
}

func TestRenderSilent(t *testing.T) {
	cur, prev := newWeek(mustTime("2026-12-09T10:00:00Z")), newWeek(mustTime("2026-12-02T10:00:00Z"))
	prev.hit("es", "1.1.1.1", 0)
	cur.hit("wp", "1.1.1.1", 0)
	d := section(renderReport(cur, prev, Seen{}, nil, testMeta), "Decoys")
	i := strings.Index(d, "Silent this week:")
	if i < 0 || !strings.Contains(d[i:], "es") {
		t.Fatalf("got %q", d)
	}
}

func TestRenderFamilies(t *testing.T) {
	w := newWeek(mustTime("2026-12-09T10:00:00Z"))
	fams := []*Family{
		{ID: "a", Name: "Rusty Hydra", Size: 4, First: "2026-12-08T01:00:00Z", Last: "2026-12-09T01:00:00Z"},
		{ID: "b", Name: "Old Crow", Size: 3, First: "2026-11-01T01:00:00Z", Last: "2026-12-10T01:00:00Z"},
		{ID: "c", Name: "Gone Moth", Size: 3, First: "2026-11-01T01:00:00Z", Last: "2026-11-02T01:00:00Z"},
	}
	f := section(renderReport(w, nil, Seen{}, fams, testMeta), "Families")
	if !strings.Contains(f, "Rusty Hydra") || !strings.Contains(f, "Old Crow") || strings.Contains(f, "Gone Moth") {
		t.Fatalf("got %q", f)
	}
}

func TestSeenCap(t *testing.T) {
	s := Seen{}
	for i := 0; i < seenMax; i++ {
		s[fmt.Sprint("old", i)] = 1
	}
	w := newWeek(time.Now())
	w.cmd("brand new")
	s.absorb(w, 2)
	if len(s) != seenMax {
		t.Fatalf("len %d", len(s))
	}
	if s[seenKey("cmd", "brand new")] != 2 {
		t.Fatal("newest entry dropped")
	}
}

func reportFiles(t *testing.T, b *brain) []string {
	t.Helper()
	var out []string
	for _, r := range b.reportList() {
		out = append(out, r.ID)
	}
	return out
}

func TestWeekTickWrites(t *testing.T) {
	b := testBrain(t)
	b.wk = newWeek(mustTime("2026-12-02T10:00:00Z"))
	b.wk.hit("wp", "1.1.1.1", 0)
	b.weekTick(mustTime("2026-12-07T00:00:30Z"))
	if got := reportFiles(t, b); len(got) != 1 || got[0] != "2026-W49" {
		t.Fatalf("reports %v", got)
	}
	if b.wk.ID != "2026-W50" || b.prevWk == nil || b.prevWk.ID != "2026-W49" {
		t.Fatalf("wk %s prev %+v", b.wk.ID, b.prevWk)
	}
}

func TestWeekTickSkipsEmpty(t *testing.T) {
	b := testBrain(t)
	b.wk = newWeek(mustTime("2026-12-02T10:00:00Z"))
	b.weekTick(mustTime("2026-12-07T00:00:30Z"))
	if got := reportFiles(t, b); len(got) != 0 {
		t.Fatalf("reports %v", got)
	}
	if b.wk.ID != "2026-W50" {
		t.Fatalf("wk %s", b.wk.ID)
	}
}

func TestWeekTickAfterLongStop(t *testing.T) {
	b := testBrain(t)
	b.wk = newWeek(mustTime("2026-11-04T10:00:00Z"))
	b.wk.hit("wp", "1.1.1.1", 0)
	b.weekTick(mustTime("2026-12-09T10:00:00Z"))
	if got := reportFiles(t, b); len(got) != 1 || got[0] != "2026-W45" {
		t.Fatalf("reports %v", got)
	}
}

func TestFirstStart(t *testing.T) {
	b := testBrain(t)
	b.weekTick(time.Now().UTC())
	if got := reportFiles(t, b); len(got) != 0 {
		t.Fatalf("reports %v", got)
	}
}

func TestRotate(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 30; i++ {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("2026-W%02d.md", i)), []byte("x"), 0o640)
	}
	rotateReports(dir, 26)
	ents, _ := os.ReadDir(dir)
	if len(ents) != 26 || ents[0].Name() != "2026-W05.md" {
		t.Fatalf("left %d, first %s", len(ents), ents[0].Name())
	}
}

func TestReportNowNoReset(t *testing.T) {
	b := testBrain(t)
	b.wk.hit("wp", "1.1.1.1", 0)
	md := b.reportNow()
	if !strings.Contains(md, "weekly report — "+b.wk.ID) || b.wk.Traps["wp"].Hits != 1 {
		t.Fatal("reportNow changed the week or rendered the wrong one")
	}
	if got := reportFiles(t, b); len(got) != 0 {
		t.Fatalf("reports %v", got)
	}
}
