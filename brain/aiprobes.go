package main

import (
	"regexp"
	"strings"
)

// reAIPath matches requests that look for AI infrastructure: MCP servers
// (streamable HTTP, SSE, well-known manifests) and LLM APIs (OpenAI-style
// /v1, Ollama /api).
var reAIPath = regexp.MustCompile(`(?i)^(?:/api)?/mcp(?:/|$|\.json)|^/sse/?$|^/messages/?$|^/\.well-known/(?:mcp|ai-plugin|agent)|^(?:/openai|/anthropic|/ollama|/llm)?/v1(?:beta)?/(?:models|chat/completions|completions|embeddings|messages|responses)\b|^/api/(?:tags|generate|chat|ps|show|pull|embed(?:dings)?)\b`)

func aiPath(p string) bool {
	p, _, _ = strings.Cut(p, "?")
	return reAIPath.MatchString(p)
}

// aiProbe counts one lure event that went looking for AI infrastructure:
// an MCP path or call on the fake MCP, an Ollama probe, or a web path no
// decoy answers. Caller holds b.mu.
func (b *brain) aiProbe(ip, trap, action, d string) {
	key := ""
	switch {
	case trap == "mcp" && action == "call":
		key = "MCP tools/call"
	case trap == "mcp":
		if _, path, ok := strings.Cut(d, " "); ok && strings.HasPrefix(path, "/") {
			key, _, _ = strings.Cut(path, "?")
		} else if d != "" {
			key = "MCP " + d
		}
	case trap == "miss", trap == "ollama" && action == "probe":
		if path, _, _ := strings.Cut(d, "?"); aiPath(path) {
			key = path
		}
	}
	if key = cutChars(strings.TrimSpace(key), maxItemChars); key == "" {
		return
	}
	bumpCap(b.wk.AIProbes, key, capMisses)
	b.game().AIProbes++
	b.gameDirty = true
	addCap(b.wk.AIProbeIPs, ip, capIPs)
}
