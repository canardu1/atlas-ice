package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLabSavesAndLoads(t *testing.T) {
	b, _ := labStudied(t)
	labVisitOf(b, labT0, "ssh", "198.51.100.8", labFresh(1))
	b.save()
	b2 := newBrain(b.cfg)
	x, _ := json.Marshal(b.lab)
	y, _ := json.Marshal(b2.lab)
	if string(x) != string(y) || !reflect.DeepEqual(b.lab.Known, b2.lab.Known) || b2.labBroken {
		t.Fatalf("saved %s\nloaded %s", x, y)
	}
	p := filepath.Join(b.cfg.DataDir, "lab.json")
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", st, err)
	}
	os.Remove(p)
	b.save()
	if _, err := os.Stat(p); err == nil {
		t.Error("nothing changed: nothing to write")
	}
}

func TestLabSetsABrokenFileAside(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lab.json"), []byte(`{"finds":[{"id":`), 0o640)
	b := newBrain(config{DataDir: dir})
	kept, _ := filepath.Glob(filepath.Join(dir, "lab.json.broken-*"))
	if !b.labBroken || len(kept) != 1 || len(b.lab.Finds) != 0 {
		t.Fatalf("broken %v, kept %v", b.labBroken, kept)
	}
	if raw, _ := os.ReadFile(kept[0]); string(raw) != `{"finds":[{"id":` {
		t.Error("the broken file must be kept as it was")
	}
	log := filepath.Join(dir, "shell.log")
	os.WriteFile(log, []byte(labShellLine(labT0, "198.51.100.7", labDrop)), 0o640)
	b.labBackfill(log, "")
	if len(b.lab.Finds) != 0 {
		t.Error("after a broken file the old logs would bring back what was already studied")
	}
}

func labShellLine(at time.Time, ip, cmd string) string {
	j, _ := json.Marshal(map[string]any{"event": map[string]any{"DateTime": at.Format(time.RFC3339), "Protocol": "SSH", "Status": "Start", "SourceIp": ip, "Command": cmd}})
	return string(j) + "\n"
}

func TestLabBackfill(t *testing.T) {
	b := testBrain(t)
	priv := make(chan []byte, 50)
	b.clients[priv] = true
	dir := t.TempDir()
	shell, lures := filepath.Join(dir, "shell.log"), filepath.Join(dir, "lures.log")
	day := func(n int) time.Time { return labT0.AddDate(0, 0, n) }
	os.WriteFile(shell, []byte(labShellLine(day(0), "198.51.100.9", labDrop)), 0o640)
	os.WriteFile(shell+".1", []byte("not json\n"+labShellLine(day(-1), "198.51.100.8", labFresh(2))), 0o640)
	f, _ := os.Create(shell + ".2.gz")
	z := gzip.NewWriter(f)
	fmt.Fprint(z, labShellLine(day(-2), "198.51.100.7", labDrop))
	z.Close()
	f.Close()
	os.WriteFile(lures, []byte(`{"t":"2026-12-21T09:00:00Z","trap":"redis","ip":"198.51.100.5","action":"config","detail":"dir /etc/cron.d"}`+"\n"), 0o640)
	b.labBackfill(shell, lures)
	var got []string
	for _, f := range b.lab.Finds {
		got = append(got, f.T[:10]+" "+f.Trap+" "+f.IP)
	}
	if strings.Join(got, ", ") != "2026-12-20 ssh 198.51.100.7, 2026-12-21 redis 198.51.100.5, 2026-12-21 ssh 198.51.100.8" {
		t.Fatalf("%q", got)
	}
	if b.game().XP != 0 || len(priv) > 3 || len(b.labOpen) != 0 {
		t.Errorf("xp %d, %d messages, %d visits open", b.game().XP, len(priv), len(b.labOpen))
	}
	if _, err := os.Stat(filepath.Join(b.cfg.DataDir, "lab.json")); err != nil {
		t.Error("the result is saved at once, or the next start would read the logs again")
	}
	b.lab.Finds = nil
	b.labBackfill(shell, lures)
	if len(b.lab.Finds) != 0 {
		t.Error("it runs once")
	}
}

func TestLabReadsPastAHugeLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	os.WriteFile(p, []byte("one\n"+strings.Repeat("x", 5<<20)+"\ntwo\nlast"), 0o640)
	var got []string
	labReadLog(p, 64<<20, func(l []byte) { got = append(got, string(l)) })
	if strings.Join(got, " ") != "one two last" {
		t.Errorf("%d lines", len(got))
	}
}
