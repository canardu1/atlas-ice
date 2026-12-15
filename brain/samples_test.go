package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The dossier lists the samples the fake shell kept for this attacker: the
// latest hash and size per path, nothing from other attackers.
func TestDossierListsSamples(t *testing.T) {
	b := testBrain(t)
	dir := filepath.Join(b.cfg.DataDir, "shell", "samples")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "index.jsonl"), []byte(
		`{"t":"2026-12-15T10:00:00Z","ip":"198.51.100.9","path":"/var/.c/.s/.u","sha256":"aaa","size":5}`+"\n"+
			`{"t":"2026-12-15T10:00:01Z","ip":"198.51.100.9","path":"/var/.c/.s/.u","sha256":"bbb","size":10}`+"\n"+
			`{"t":"2026-12-15T10:00:02Z","ip":"203.0.113.5","path":"/tmp/x","sha256":"ccc","size":3}`+"\n"+
			"not json\n"), 0o600)
	b.mu.Lock()
	b.bestCommand("198.51.100.9", "echo -n part1 > /var/.c/.s/.u", false)
	b.mu.Unlock()
	d := lockedDossier(b, "198.51.100.9")
	got, _ := d["samples"].([]sampleRef)
	if len(got) != 1 || got[0].SHA256 != "bbb" || got[0].Size != 10 || got[0].Path != "/var/.c/.s/.u" {
		t.Fatalf("samples %+v", got)
	}
}
