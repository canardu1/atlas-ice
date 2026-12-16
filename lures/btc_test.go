package main

import (
	"encoding/base64"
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

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func rpcResult(t *testing.T, w *httptest.ResponseRecorder) (any, map[string]any) {
	t.Helper()
	var res struct {
		Result any            `json:"result"`
		Error  map[string]any `json:"error"`
	}
	json.Unmarshal(w.Body.Bytes(), &res)
	return res.Result, res.Error
}

func noBTCDelays(t *testing.T) {
	t.Helper()
	u, s := btcUnlockDelay, btcSendDelay
	btcUnlockDelay, btcSendDelay = 0, 0
	t.Cleanup(func() { btcUnlockDelay, btcSendDelay = u, s; btcUnlocked.reset() })
}

var goodAuth = basic(MachineBTCRpcUser, MachineBTCRpcPass)

// Only the rpcuser/rpcpassword of the fake bitcoin.conf open the node, like a
// real bitcoind; every guess is logged either way.
func TestBTCOnlyTheConfCredentials(t *testing.T) {
	logged := captureLog(t)
	w := btcCall(t, basic("rpcuser", "rpcpass"), "getbalance", "[]")
	if w.Code != 401 || w.Body.Len() != 0 {
		t.Fatalf("wrong credentials: %d %q", w.Code, w.Body.String())
	}
	w = btcCall(t, goodAuth, "getbalance", "[]")
	if res, e := rpcResult(t, w); w.Code != 200 || res != 4.73102885 || e != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = btcCall(t, goodAuth, "getnetworkinfo", "[]")
	if !strings.Contains(w.Body.String(), MachineBTCSubver) {
		t.Fatalf("subversion: %s", w.Body.String()[:200])
	}
	out := logged()
	if !strings.Contains(out, `"action":"login","detail":"rpcuser:rpcpass (try 1, refused)"`) ||
		!strings.Contains(out, `"action":"login","detail":"`+MachineBTCRpcUser+`:`) {
		t.Fatalf("both guesses logged:\n%s", out)
	}
	if strings.Count(out, `"action":"rpc"`) != 2 {
		t.Fatalf("the two accepted calls logged:\n%s", out)
	}
}

// The wallet is encrypted: key and send calls want the passphrase, and only
// the bait passphrases from wallet_password.txt unlock it.
func TestBTCWalletIsEncrypted(t *testing.T) {
	noBTCDelays(t)
	logged := captureLog(t)
	_, e := rpcResult(t, btcCall(t, goodAuth, "sendtoaddress", `["bc1qthief9w7l2mn5p8q0", 4.7]`))
	if e == nil || e["code"] != -13.0 {
		t.Fatalf("locked wallet must ask for the passphrase: %v", e)
	}
	_, e = rpcResult(t, btcCall(t, goodAuth, "walletpassphrase", `["hunter2", 60]`))
	if e == nil || e["code"] != -14.0 {
		t.Fatalf("wrong passphrase: %v", e)
	}
	res, e := rpcResult(t, btcCall(t, goodAuth, "walletpassphrase", `["`+btcPassphrases()[0]+`", 60]`))
	if e != nil || res != nil {
		t.Fatalf("bait passphrase: %v %v", res, e)
	}
	info, _ := rpcResult(t, btcCall(t, goodAuth, "getwalletinfo", "[]"))
	if u, _ := info.(map[string]any)["unlocked_until"].(float64); u == 0 {
		t.Fatalf("unlocked_until after unlock: %v", info)
	}
	if !strings.Contains(logged(), `"action":"unlock"`) {
		t.Fatal("unlock attempts are logged")
	}
}

// Unlocked, a drain starts and then fails like a real node would; the target
// is logged for the ban. No txid is ever made up.
func TestBTCHeistFailsCredibly(t *testing.T) {
	noBTCDelays(t)
	logged := captureLog(t)
	btcCall(t, goodAuth, "walletpassphrase", `["`+btcPassphrases()[0]+`", 600]`)
	res, e := rpcResult(t, btcCall(t, goodAuth, "sendtoaddress", `["bc1qthief9w7l2mn5p8q0", 1.5]`))
	if res != nil || e == nil || !strings.Contains(e["message"].(string), "change address") {
		t.Fatalf("partial send: %v %v", res, e)
	}
	res, e = rpcResult(t, btcCall(t, goodAuth, "sendtoaddress", `["bc1qthief9w7l2mn5p8q0", 4.73102885, "", "", true]`))
	if res != nil || e == nil || e["code"] != -26.0 {
		t.Fatalf("sweep: %v %v", res, e)
	}
	if !strings.Contains(logged(), `"action":"heist","detail":"sendtoaddress [bc1qthief9w7l2mn5p8q0 1.5]"`) {
		t.Fatalf("the drain target must be logged:\n%s", logged())
	}
}

// A descriptor wallet has no dumpprivkey/dumpwallet, as on Bitcoin Core 27.
func TestBTCWalletKeys(t *testing.T) {
	logged := captureLog(t)
	for _, m := range []string{"dumpprivkey", "dumpwallet"} {
		res, e := rpcResult(t, btcCall(t, goodAuth, m, `["x"]`))
		if res != nil || e == nil || e["message"] != "Only legacy wallets are supported by this command" {
			t.Fatalf("%s: %v %v", m, res, e)
		}
	}
	if !strings.Contains(logged(), `"action":"wallet","detail":"dumpprivkey`) {
		t.Fatalf("%s", logged())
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
