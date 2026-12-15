package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func btcCall(t *testing.T, auth, method string, params string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"jsonrpc":"1.0","id":"probe","method":"`+method+`","params":`+params+`}`))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	bitcoinRPC(w, r)
	return w
}

// Probes and missing credentials get the real node's 401, and are logged.
func TestBTCNeedsAuth(t *testing.T) {
	logged := captureLog(t)
	w := httptest.NewRecorder()
	bitcoinRPC(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	w = btcCall(t, "", "getbalance", "[]")
	if w.Code != 401 {
		t.Fatalf("%d", w.Code)
	}
	out := logged()
	if !strings.Contains(out, `"action":"probe"`) || !strings.Contains(out, `"action":"login","detail":"(no credentials)"`) {
		t.Fatalf("probe and the empty login must be logged:\n%s", out)
	}
}

// With credentials of any kind the node answers, and the guess is logged.
func TestBTCRPCAnswers(t *testing.T) {
	logged := captureLog(t)
	w := btcCall(t, "Basic cnBjdXNlcjpycGNwYXNz", "getbalance", "[]")
	var res struct {
		Result any `json:"result"`
		Error  any `json:"error"`
	}
	json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || res.Result != 4.73102885 || res.Error != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = btcCall(t, "Basic cnBjdXNlcjpycGNwYXNz", "getnetworkinfo", "[]")
	if !strings.Contains(w.Body.String(), MachineBTCSubver) {
		t.Fatalf("subversion: %s", w.Body.String()[:200])
	}
	out := logged()
	if !strings.Contains(out, `"action":"login","detail":"rpcuser:rpcpass (try 1)"`) {
		t.Fatalf("the credential guess is logged:\n%s", out)
	}
	if strings.Count(out, `"action":"rpc"`) != 2 {
		t.Fatalf("both calls logged:\n%s", out)
	}
}

// sendtoaddress "succeeds" with a txid and logs the heist target for the ban.
func TestBTCHeist(t *testing.T) {
	logged := captureLog(t)
	w := btcCall(t, "Basic cnBjdXNlcjpycGNwYXNz", "sendtoaddress", `["bc1qthief9w7l2mn5p8q0", 4.7]`)
	if !strings.Contains(w.Body.String(), "4a5e1e4baab89f") {
		t.Fatalf("a plausible txid answers the drain: %s", w.Body.String())
	}
	out := logged()
	if !strings.Contains(out, `"action":"heist","detail":"sendtoaddress [bc1qthief9w7l2mn5p8q0 4.7]"`) {
		t.Fatalf("the drain target must be logged:\n%s", out)
	}
}

// Key material requests log "wallet" (dumpprivkey answers a plausible WIF).
func TestBTCWalletKeys(t *testing.T) {
	logged := captureLog(t)
	w := btcCall(t, "Basic cnBjdXNlcjpycGNwYXNz", "dumpprivkey", `["`+MachineBTCAddress+`"]`)
	if !strings.Contains(w.Body.String(), `"result":"L5o`) {
		t.Fatalf("%s", w.Body.String()[:120])
	}
	out := logged()
	if !strings.Contains(out, `"action":"wallet","detail":"dumpprivkey`) {
		t.Fatalf("%s", out)
	}
}

// The bait wallet.dat answers as octet-stream with the node magic and address.
func TestBTCWalletFile(t *testing.T) {
	logged := captureLog(t)
	h := webLures(map[string]bool{"bait": true})
	for _, p := range []string{"/wallet.dat", "/.bitcoin/wallet.dat"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/octet-stream" ||
			!strings.Contains(w.Body.String(), "bitcore") || !strings.Contains(w.Body.String(), MachineBTCAddress) {
			t.Fatalf("%s: %d %v", p, w.Code, w.Header())
		}
	}
	if strings.Count(logged(), `"trap":"bait"`) != 2 {
		t.Fatalf("both grabs logged:\n%s", logged())
	}
}
