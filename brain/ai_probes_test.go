package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func lureEv(ip, trap, action, detail string) string {
	j, _ := json.Marshal(map[string]string{"t": "2026-12-16T10:00:00Z", "trap": trap, "ip": ip, "action": action, "detail": detail})
	return string(j)
}

func TestAIPathMatches(t *testing.T) {
	for _, p := range []string{"/mcp", "/mcp/", "/api/mcp", "/sse", "/messages/", "/.well-known/mcp.json", "/v1/models", "/v1/chat/completions", "/api/tags", "/api/generate", "/openai/v1/models", "/v1beta/models", "/mcp?x=1"} {
		if !aiPath(p) {
			t.Errorf("not an AI probe: %q", p)
		}
	}
	for _, p := range []string{"/", "/wp-login.php", "/.env", "/api/version", "/health", "/mcpanel", "/v1/users", "/api/v1/pods"} {
		if aiPath(p) {
			t.Errorf("false AI probe: %q", p)
		}
	}
}

// Requests looking for MCP servers and LLM APIs, answered or not, get their
// own report section.
func TestReportAIInfrastructureDiscovery(t *testing.T) {
	b := testBrain(t)
	for _, e := range [][4]string{
		{"198.51.100.1", "miss", "path", "/mcp/"},
		{"198.51.100.1", "miss", "path", "/v1/models"},
		{"198.51.100.2", "miss", "path", "/v1/models"},
		{"198.51.100.2", "miss", "path", "/wp-login.php"},
		{"198.51.100.3", "mcp", "probe", "GET /sse"},
		{"198.51.100.3", "mcp", "probe", "initialize"},
		{"198.51.100.3", "mcp", "call", "read_file|{}"},
		{"198.51.100.4", "ollama", "probe", "/api/tags"},
	} {
		b.onLure(lureEv(e[0], e[1], e[2], e[3]))
	}
	want := map[string]int{"/mcp/": 1, "/v1/models": 2, "/sse": 1, "MCP initialize": 1, "MCP tools/call": 1, "/api/tags": 1}
	for k, n := range want {
		if b.wk.AIProbes[k] != n {
			t.Errorf("%s: want %d, got %d (%v)", k, n, b.wk.AIProbes[k], b.wk.AIProbes)
		}
	}
	if len(b.wk.AIProbes) != len(want) || len(b.wk.AIProbeIPs) != 4 {
		t.Fatalf("probes %v ips %v", b.wk.AIProbes, b.wk.AIProbeIPs)
	}
	sec := section(renderReport(b.wk, nil, Seen{}, nil, testMeta), "AI infrastructure discovery")
	if !strings.Contains(sec, "7 requests from 4 addresses") || !strings.Contains(sec, "| `/v1/models` | 2 |") {
		t.Fatalf("section:\n%s", sec)
	}
	if strings.Index(sec, "/v1/models") > strings.Index(sec, "/mcp/") {
		t.Fatal("most requested first")
	}
}
