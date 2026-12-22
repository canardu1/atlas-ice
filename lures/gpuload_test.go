package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The fake shell's nvidia-smi follows the same clock (gpuload.go in the
// Beelzebub patches). Both tests pin these moments: change one, change both.
const (
	gpuIdleAt = 1766000000
)

var gpuVectors = map[int64]bool{
	1766000000: false,
	1766017860: false,
	1766017920: true,
	1766018580: true,
	1766018640: false,
	1766021460: false,
	1766021520: true,
	1766022060: true,
	1766022120: false,
}

func TestGPULoadComesAndGoes(t *testing.T) {
	loaded, total := 0, 0
	for s := int64(1766016000); s < 1766016000+14*86400; s += 60 {
		total++
		if ok, until := gpuLoad(time.Unix(s, 0)); ok {
			loaded++
			if left := until.Unix() - s; left <= 0 || left > 1800 {
				t.Fatalf("at %d the model stays %d more seconds", s, left)
			}
		}
	}
	if pct := loaded * 100 / total; pct < 5 || pct > 25 {
		t.Fatalf("a model is loaded %d%% of the time: want now and then", pct)
	}
}

func TestGPULoadVector(t *testing.T) {
	for at, want := range gpuVectors {
		if ok, _ := gpuLoad(time.Unix(at, 0)); ok != want {
			t.Errorf("%d: loaded %v, want %v", at, ok, want)
		}
	}
}

func TestOllamaListsTheLoadedModel(t *testing.T) {
	captureLog(t)
	defer func() { ollamaNow = time.Now }()
	at := time.Unix(1766016000, 0)
	for ok := false; !ok; at = at.Add(time.Minute) {
		ok, _ = gpuLoad(at.Add(time.Minute))
	}
	ollamaNow = func() time.Time { return at }
	var ps struct {
		Models []struct {
			Name     string
			SizeVRAM int64     `json:"size_vram"`
			Expires  time.Time `json:"expires_at"`
		}
	}
	getJSON(t, ollama, "/api/ps", &ps)
	if len(ps.Models) != 1 || ps.Models[0].Name != "qwen2.5-coder:32b" || ps.Models[0].SizeVRAM>>20 > gpuUsedMiB || !ps.Models[0].Expires.After(at) || ps.Models[0].Expires.After(at.Add(5*time.Minute)) {
		t.Fatalf("%+v", ps.Models)
	}
}

// Whoever sent a prompt finds its model in memory for the next five minutes.
func TestOllamaKeepsThePromptedModel(t *testing.T) {
	captureLog(t)
	defer func() { ollamaNow = time.Now }()
	now := time.Unix(gpuIdleAt, 0)
	ollamaNow = func() time.Time { return now }
	ollamaUsed("198.51.100.9", "llama3.1:70b")
	ollamaUsed("198.51.100.9", "made-up:1b")
	ps := func(ip string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/ps", nil)
		r.RemoteAddr = ip + ":1234"
		ollama(w, r)
		return w.Body.String()
	}
	if out := ps("198.51.100.9"); !strings.Contains(out, "llama3.1:70b") || strings.Contains(out, "made-up") {
		t.Fatalf("%s", out)
	}
	if out := ps("198.51.100.10"); out != `{"models":[]}` {
		t.Fatalf("others see idle GPUs: %s", out)
	}
	now = now.Add(6 * time.Minute)
	if out := ps("198.51.100.9"); strings.Contains(out, "llama3.1") {
		t.Fatalf("after five minutes it is unloaded: %s", out)
	}
}
