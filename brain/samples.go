package main

// Samples: the fake shell (Beelzebub patch 0008) keeps what attackers write
// into its fake filesystem under /var/lib/atlas-ice/shell/samples, with an
// index.jsonl of attacker, path, SHA-256 and size. A file sent with scp is only in the
// index (patch 0033). The dossier reads it.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
)

type sampleRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`

	HashOnly bool `json:"hashOnly,omitempty"` // sent with scp: the content is not kept
}

// samplesOf returns the latest sample per path for ip, oldest path first.
func (b *brain) samplesOf(ip string) []sampleRef {
	f, err := os.Open(filepath.Join(b.cfg.DataDir, "shell", "samples", "index.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var order []string
	last := map[string]sampleRef{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		var l struct {
			IP, Path, SHA256 string
			Size             int
			Kept             *bool
		}
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.IP != ip || l.Path == "" {
			continue
		}
		if _, ok := last[l.Path]; !ok {
			order = append(order, l.Path)
		}
		last[l.Path] = sampleRef{cut(l.Path, 200), cut(l.SHA256, 64), l.Size, l.Kept != nil && !*l.Kept}
	}
	out := make([]sampleRef, 0, len(order))
	for _, p := range order {
		out = append(out, last[p])
	}
	if len(out) > 40 {
		out = out[len(out)-40:]
	}
	return out
}
