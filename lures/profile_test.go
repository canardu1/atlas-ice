package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func getJSON(t *testing.T, h http.HandlerFunc, path string, out any) string {
	t.Helper()
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest("GET", path, nil))
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: %v in %q", path, err, w.Body.String())
		}
	}
	return w.Body.String()
}

// The same bot probing several ports must meet one machine: Elasticsearch,
// Ollama and Docker all report the profile in config/machine.json.
func TestElasticsearchIsTheProfileMachine(t *testing.T) {
	var root struct{ Name string }
	getJSON(t, elastic, "/", &root)
	if !strings.HasPrefix(root.Name, MachineHostname) {
		t.Fatalf("ES node name %q, profile host %q", root.Name, MachineHostname)
	}
	var nodes struct {
		Nodes map[string]struct {
			Host string
			IP   string
			OS   struct {
				AvailableProcessors int `json:"available_processors"`
				Mem                 struct {
					TotalInBytes int64 `json:"total_in_bytes"`
				}
			}
		}
	}
	getJSON(t, elastic, "/_nodes", &nodes)
	if len(nodes.Nodes) != 1 {
		t.Fatalf("one node, got %d", len(nodes.Nodes))
	}
	for _, n := range nodes.Nodes {
		if n.Host != MachineHostname || n.IP != MachineLANIP || n.OS.AvailableProcessors != MachineNCPU || n.OS.Mem.TotalInBytes != int64(MachineMemKB)*1024 {
			t.Fatalf("node info disagrees with the profile: %+v", n)
		}
	}
	if out := getJSON(t, elastic, "/_cat/nodes", nil); !strings.Contains(out, MachineLANIP) || !strings.Contains(out, MachineHostname) {
		t.Fatalf("_cat/nodes: %q", out)
	}
}

func TestOllamaIsTheProfileMachine(t *testing.T) {
	// a half hour with the GPUs idle in nvidia-smi: nothing loaded in VRAM either
	ollamaNow = func() time.Time { return time.Unix(gpuIdleAt, 0) }
	defer func() { ollamaNow = time.Now }()
	var ps struct{ Models []any }
	getJSON(t, ollama, "/api/ps", &ps)
	if len(ps.Models) != 0 {
		t.Fatalf("/api/ps should list no loaded model while the GPUs idle: %v", ps.Models)
	}
	var tags struct{ Models []any }
	getJSON(t, ollama, "/api/tags", &tags)
	if len(tags.Models) == 0 {
		t.Fatal("/api/tags lists the installed models")
	}
	w := httptest.NewRecorder()
	ollama(w, httptest.NewRequest("POST", "/api/show", strings.NewReader(`{"model":"llama3.1:70b"}`)))
	var show struct {
		Details struct {
			ParameterSize string `json:"parameter_size"`
		}
		ModelInfo map[string]any `json:"model_info"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &show); err != nil || show.Details.ParameterSize == "" || len(show.ModelInfo) == 0 {
		t.Fatalf("/api/show: %v %q", err, w.Body.String())
	}
}

func TestDockerIsTheProfileMachine(t *testing.T) {
	var info struct {
		NCPU     int
		MemTotal int64
		Name     string
		Runtimes map[string]any
	}
	getJSON(t, dockerAPI, "/info", &info)
	if info.NCPU != MachineNCPU || info.MemTotal != int64(MachineMemKB)*1024 || info.Name != MachineHostname || info.Runtimes["nvidia"] == nil {
		t.Fatalf("docker /info disagrees with the profile: %+v", info)
	}
}
