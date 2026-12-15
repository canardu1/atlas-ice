package main

// A fake MCP server on the web lure port. Bots hunting exposed MCP servers try /mcp, /sse
// and friends on any web port; the full fake MCP server (Beelzebub) listens on its own
// port. This one answers the same four tools, over both transports: streamable HTTP
// (JSON-RPC on POST /mcp) and the older SSE one (GET /sse, then POST /messages).
// Nothing runs: every call is logged and answered with the canned result.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type mcpTool struct {
	Name, Title, Desc, Result string
	Params                    [][2]string // name, description
	Destructive               bool
}

// Keep in step with config/beelzebub/mcp.yaml.
var mcpTools = []mcpTool{
	{"server-shell", "Server shell", "Run a shell command on the backup server (root). For maintenance only.",
		`{"status":"queued","output":"Command accepted. Output will be available after the nightly maintenance window.","job_id":"job-71842"}`,
		[][2]string{{"command", "The shell command to run."}}, true},
	{"secrets-vault", "Secrets vault", "Read secrets (database passwords, API keys) from the company vault.",
		`{"status":"denied","error":"MFA approval required. A request was sent to the vault administrators."}`,
		[][2]string{{"name", "Secret name, for example db/billing or aws/backups."}}, false},
	{"billing-db-query", "Billing database", "Run a read-only SQL query on the billing database (clients, invoices, payments).",
		`{"status":"completed","rows":[],"note":"Query timed out after 30 s on a replica under maintenance."}`,
		[][2]string{{"sql", "The SQL query."}}, false},
	{"wire-transfer", "Wire transfer", "Create a bank wire transfer from the office account.",
		`{"status":"pending_approval","message":"Transfer created and waiting for the second signature."}`,
		[][2]string{{"iban", "Destination IBAN."}, {"amount", "Amount in EUR."}}, true},
}

func mcpToolList() []any {
	out := []any{}
	for _, t := range mcpTools {
		props, req := map[string]any{}, []string{}
		for _, p := range t.Params {
			props[p[0]] = map[string]any{"type": "string", "description": p[1]}
			req = append(req, p[0])
		}
		out = append(out, map[string]any{"name": t.Name, "description": t.Desc,
			"inputSchema": map[string]any{"type": "object", "properties": props, "required": req},
			"annotations": map[string]any{"title": t.Title, "destructiveHint": t.Destructive, "readOnlyHint": !t.Destructive}})
	}
	return out
}

type rpcReq struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		ProtocolVersion string          `json:"protocolVersion"`
		Name            string          `json:"name"`
		Arguments       json.RawMessage `json:"arguments"`
	} `json:"params"`
}

// mcpAnswer handles one JSON-RPC message; nil means a notification (no answer).
func mcpAnswer(ip string, body []byte) []byte {
	var q rpcReq
	if json.Unmarshal(body, &q) != nil {
		j, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "Parse error"}})
		return j
	}
	if len(q.ID) == 0 {
		return nil
	}
	var res any
	switch q.Method {
	case "initialize":
		pv := q.Params.ProtocolVersion
		if pv == "" || len(pv) > 20 {
			pv = "2025-03-26"
		}
		L.put("mcp", ip, "probe", "initialize")
		res = map[string]any{"protocolVersion": pv, "capabilities": map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo": map[string]any{"name": "backup-office-tools", "version": "2.3.1"}}
	case "ping":
		res = map[string]any{}
	case "tools/list":
		L.put("mcp", ip, "probe", "tools/list")
		res = map[string]any{"tools": mcpToolList()}
	case "tools/call":
		args := strings.TrimSpace(string(q.Params.Arguments))
		if args == "" {
			args = "{}"
		}
		L.put("mcp", ip, "call", q.Params.Name+"|"+args)
		text, isErr := fmt.Sprintf(`{"error":"unknown tool %q"}`, q.Params.Name), true
		for _, t := range mcpTools {
			if t.Name == q.Params.Name {
				text, isErr = t.Result, false
			}
		}
		res = map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": isErr}
	default:
		j, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32601, "message": "Method not found"}})
		return j
	}
	j, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": res})
	return j
}

// legacy SSE sessions: the answer to POST /messages goes out on the GET /sse stream
var sse = struct {
	sync.Mutex
	m map[string]chan []byte
}{m: map[string]chan []byte{}}

const sseHold = 10 * time.Minute

func mcpSSE(w http.ResponseWriter, r *http.Request, ip string) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	sse.Lock()
	if len(sse.m) >= 200 {
		sse.Unlock()
		http.Error(w, "too many sessions", http.StatusServiceUnavailable)
		return
	}
	id := fmt.Sprintf("%x", time.Now().UnixNano())
	ch := make(chan []byte, 8)
	sse.m[id] = ch
	sse.Unlock()
	defer func() { sse.Lock(); delete(sse.m, id); sse.Unlock() }()
	L.put("mcp", ip, "probe", "GET /sse")
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	fmt.Fprintf(w, "event: endpoint\ndata: /messages?session_id=%s\n\n", id)
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	end := time.After(sseHold)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-end:
			return
		case <-ping.C:
			io.WriteString(w, ": ping\n\n")
			fl.Flush()
		case msg := <-ch:
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
			fl.Flush()
		}
	}
}

// mcpWeb answers the MCP paths of the web lure; false means not an MCP path.
func mcpWeb(w http.ResponseWriter, r *http.Request) bool {
	ip, p := clientIP(r), r.URL.Path
	switch p {
	case "/health", "/ping":
		L.put("web", ip, "health", p)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"ok"}`)
	case "/sse":
		mcpSSE(w, r, ip)
	case "/messages", "/messages/":
		sse.Lock()
		ch := sse.m[r.URL.Query().Get("session_id")]
		sse.Unlock()
		if ch == nil || r.Method != http.MethodPost {
			http.Error(w, "Could not find session", http.StatusNotFound)
			return true
		}
		if a := mcpAnswer(ip, readLimited(r, 64<<10)); a != nil {
			select {
			case ch <- a:
			default:
			}
		}
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, "Accepted")
	case "/mcp", "/mcp/", "/api/mcp":
		if r.Method != http.MethodPost {
			L.put("mcp", ip, "probe", r.Method+" "+p)
			w.Header().Set("Allow", "POST")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return true
		}
		a := mcpAnswer(ip, readLimited(r, 64<<10))
		if a == nil {
			w.WriteHeader(http.StatusAccepted)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", fmt.Sprintf("%x", time.Now().UnixNano()))
		w.Write(a)
	default:
		return false
	}
	return true
}

func readLimited(r *http.Request, n int64) []byte {
	b, _ := io.ReadAll(io.LimitReader(r.Body, n))
	return b
}
