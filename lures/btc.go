package main

// A fake Bitcoin Core JSON-RPC on :8332 — the classic drain-the-wallet trap.
// The node "forgot" rpcallowip open; only the rpcuser/rpcpassword of the fake
// shell's bitcoin.conf get in, like a real bitcoind, and every guess is
// logged. The wallet is encrypted: only the bait passphrases (the fake
// shell's ~/wallet_password.txt) unlock it, slowly. A drain then starts and
// fails the way a real node fails; no txid is ever made up.

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

var btcTries = &counter{m: map[string]int{}}

// How long walletpassphrase "derives the key" and a send "builds and signs":
// long enough to feel real, vars so tests run at once.
var (
	btcUnlockDelay = 2 * time.Second
	btcSendDelay   = 4 * time.Second
)

// btcPassphrases are the wallet passphrases the bait files hand out.
func btcPassphrases() []string {
	if v := env("BTC_WALLET_PASS", ""); v != "" {
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return []string{"Bk0ff1ce-" + baitChars("wallet-pass", alnum, 8)}
}

// btcUnlocked holds, per attacker, until when its wallet stays unlocked.
var btcUnlocked = &unlockMap{m: map[string]time.Time{}}

type unlockMap struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func (u *unlockMap) set(ip string, until time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.m) > 4096 {
		for k, t := range u.m {
			if time.Now().After(t) {
				delete(u.m, k)
			}
		}
	}
	u.m[ip] = until
}

func (u *unlockMap) until(ip string) time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	if t := u.m[ip]; time.Now().Before(t) {
		return t
	}
	return time.Time{}
}

func (u *unlockMap) reset() {
	u.mu.Lock()
	u.m = map[string]time.Time{}
	u.mu.Unlock()
}

func btcWait(d time.Duration) {
	if d > 0 {
		time.Sleep(d + time.Duration(rand.Int63n(int64(d)/2+1)))
	}
}

func btcCredsOK(user, pass string) bool {
	return subtle.ConstantTimeCompare([]byte(user), []byte(MachineBTCRpcUser)) == 1 &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(MachineBTCRpcPass)) == 1
}

const btcBest = "00000000000000000002a1b4c8e9f0d1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3"

// The one-shot answers; methods that need the request's params are handled below.
var btcReads = map[string]any{
	"getnetworkinfo": map[string]any{
		"version": MachineBTCVerNum, "subversion": MachineBTCSubver, "protocolversion": 70016,
		"localservices": "0000000000000409", "localrelay": true, "timeoffset": 0,
		"networkactive": true, "connections": 24, "connections_in": 14, "connections_out": 10,
		"relayfee": 0.00001, "incrementalfee": 0.00001,
		"networks": []map[string]any{{"name": "ipv4", "limited": false, "reachable": true}, {"name": "ipv6", "limited": false, "reachable": true}},
		"warnings": "",
	},
	"getblockchaininfo": map[string]any{
		"chain": "main", "blocks": MachineBTCBlocks, "headers": MachineBTCBlocks,
		"bestblockhash": btcBest, "difficulty": 94939214962748.6, "time": 1765988220,
		"mediantime": 1765984000, "verificationprogress": 0.9999997,
		"initialblockdownload": false, "size_on_disk": 631240789504, "pruned": false, "warnings": "",
	},
	"getblockcount":    MachineBTCBlocks,
	"getbestblockhash": btcBest,
	"getmininginfo": map[string]any{
		"blocks": MachineBTCBlocks, "difficulty": 94939214962748.6,
		"networkhashps": 6.512e+20, "pooledtx": 184220, "chain": "main", "warnings": "",
	},
	"getwalletinfo": map[string]any{
		"walletname": "wallet.dat", "walletversion": 169900, "format": "sqlite",
		"balance": MachineBTCBalance, "unconfirmed_balance": 0.0, "immature_balance": 0.0,
		"txcount": 312, "keypoololdest": 1699125844, "keypoolsize": 1000,
		"hdseedid": "3a9f1c2e7b48d605", "private_keys_enabled": true,
		"avoid_reuse": false, "scanning": false, "descriptors": true,
	},
	"getbalance":            MachineBTCBalance,
	"getunconfirmedbalance": 0.0,
	"getnewaddress":         MachineBTCAddress,
	"getrawchangeaddress":   MachineBTCAddress,
	"estimatesmartfee":      map[string]any{"feerate": 0.00001471, "blocks": 6},
	"uptime":                3412511,
	"listunspent": []map[string]any{
		{"txid": "8f2aa4b1c93d7e5f60a2b1c4d3e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b", "vout": 0,
			"address": MachineBTCAddress, "amount": 3.21000000, "confirmations": 4120,
			"spendable": true, "solvable": true, "safe": true},
		{"txid": "c3d4e5f6a7b8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081a2", "vout": 1,
			"address": MachineBTCAddress, "amount": 1.52102885, "confirmations": 9987,
			"spendable": true, "solvable": true, "safe": true},
	},
	"listtransactions": []map[string]any{
		{"address": MachineBTCAddress, "category": "receive", "amount": 3.21000000,
			"confirmations": 4120, "blockheight": 870093,
			"txid": "8f2aa4b1c93d7e5f60a2b1c4d3e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b", "time": 1764510200},
	},
	"getpeerinfo": []map[string]any{
		{"id": 0, "addr": "91.198.7.44:8333", "addrlocal": MachinePublicIP + ":38102",
			"services": "0000000000000409", "relaytxes": true, "lastsend": 1765988190,
			"conntime": 1765821400, "bytessent": 38211402, "bytesrecv": 421038812,
			"version": 70016, "subver": MachineBTCSubver, "inbound": false,
			"startingheight": MachineBTCBlocks - 412},
	},
}

func btcReply(w http.ResponseWriter, id any, result any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	var err any
	if code != 0 {
		err = map[string]any{"code": code, "message": msg}
	}
	json.NewEncoder(w).Encode(map[string]any{"result": result, "error": err, "id": id})
}

func bitcoinRPC(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	w.Header().Set("Server", "Bitcoin Core")
	// what the scanners actually do: GET to see if anything is there, then POST
	// with stolen or default credentials — every guess is logged, all accepted.
	auth := r.Header.Get("Authorization")
	if r.Method != http.MethodPost {
		L.put("btc", ip, "probe", r.Method+" "+r.URL.Path)
		w.Header().Set("WWW-Authenticate", `Basic realm="jsonrpc"`)
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "Forbidden")
		return
	}
	if auth == "" {
		L.put("btc", ip, "login", "(no credentials)")
		w.Header().Set("WWW-Authenticate", `Basic realm="jsonrpc"`)
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "Forbidden")
		return
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	user, pass, _ := strings.Cut(string(b), ":")
	n := btcTries.inc(ip)
	if err != nil || !btcCredsOK(user, pass) {
		// bitcoind: a short pause, then a bare 401 with no body
		L.put("btc", ip, "login", fmt.Sprintf("%s (try %d, refused)", cut(string(b), 120), n))
		time.Sleep(250 * time.Millisecond)
		w.Header().Set("WWW-Authenticate", `Basic realm="jsonrpc"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	L.put("btc", ip, "login", fmt.Sprintf("%s (try %d)", cut(string(b), 120), n))
	var req struct {
		Method string `json:"method"`
		Params []any  `json:"params"`
		ID     any    `json:"id"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if json.Unmarshal(body, &req) != nil || req.Method == "" {
		btcReply(w, nil, nil, -32700, "Parse error")
		return
	}
	locked := btcUnlocked.until(ip).IsZero()
	switch req.Method {
	case "sendtoaddress", "sendmany", "send", "sendall":
		L.put("btc", ip, "heist", req.Method+" "+cut(fmt.Sprint(req.Params), 300))
		if locked {
			btcReply(w, req.ID, nil, -13, "Error: Please enter the wallet passphrase with walletpassphrase first.")
			return
		}
		btcWait(btcSendDelay) // coin selection, signing...
		if btcSweep(req.Method, req.Params) {
			btcReply(w, req.ID, nil, -26, "min relay fee not met, 141 < 2350")
		} else {
			btcReply(w, req.ID, nil, -4, "Transaction needs a change address, but we can't generate it.")
		}
	case "dumpprivkey", "dumpwallet", "importprivkey", "importwallet":
		L.put("btc", ip, "wallet", req.Method+" "+cut(fmt.Sprint(req.Params), 300))
		btcReply(w, req.ID, nil, -4, "Only legacy wallets are supported by this command")
	case "signrawtransactionwithwallet", "walletprocesspsbt", "listdescriptors":
		L.put("btc", ip, "wallet", req.Method+" "+cut(fmt.Sprint(req.Params), 300))
		if locked {
			btcReply(w, req.ID, nil, -13, "Error: Please enter the wallet passphrase with walletpassphrase first.")
			return
		}
		btcWait(btcSendDelay)
		btcReply(w, req.ID, nil, -4, "Unable to sign transaction: the wallet's signing provider is busy rescanning. Try again later.")
	case "walletpassphrase":
		pass, _ := firstString(req.Params)
		L.put("btc", ip, "unlock", "walletpassphrase "+cut(pass, 80))
		btcWait(btcUnlockDelay) // key derivation is slow on purpose
		ok := false
		for _, p := range btcPassphrases() {
			if subtle.ConstantTimeCompare([]byte(pass), []byte(p)) == 1 {
				ok = true
			}
		}
		if !ok {
			btcReply(w, req.ID, nil, -14, "Error: The wallet passphrase entered was incorrect.")
			return
		}
		secs := 60.0
		if len(req.Params) > 1 {
			if f, ok := req.Params[1].(float64); ok && f > 0 {
				secs = min(f, 3600)
			}
		}
		btcUnlocked.set(ip, time.Now().Add(time.Duration(secs)*time.Second))
		btcReply(w, req.ID, nil, 0, "")
	case "walletlock":
		L.put("btc", ip, "unlock", "walletlock")
		btcUnlocked.set(ip, time.Time{})
		btcReply(w, req.ID, nil, 0, "")
	case "encryptwallet":
		L.put("btc", ip, "unlock", "encryptwallet")
		btcReply(w, req.ID, nil, -15, "Error: running with an encrypted wallet, but encryptwallet was called.")
	case "walletpassphrasechange":
		L.put("btc", ip, "unlock", "walletpassphrasechange "+cut(fmt.Sprint(req.Params), 160))
		btcWait(btcUnlockDelay)
		btcReply(w, req.ID, nil, -14, "Error: The wallet passphrase entered was incorrect.")
	case "getwalletinfo":
		L.put("btc", ip, "rpc", req.Method)
		info := map[string]any{}
		for k, v := range btcReads["getwalletinfo"].(map[string]any) {
			info[k] = v
		}
		info["unlocked_until"] = 0
		if t := btcUnlocked.until(ip); !t.IsZero() {
			info["unlocked_until"] = t.Unix()
		}
		btcReply(w, req.ID, info, 0, "")
	case "stop":
		L.put("btc", ip, "rpc", "stop")
		btcReply(w, req.ID, "Bitcoin Core stopping", 0, "")
	default:
		if res, ok := btcReads[req.Method]; ok {
			L.put("btc", ip, "rpc", req.Method)
			btcReply(w, req.ID, res, 0, "")
		} else {
			L.put("btc", ip, "rpc", req.Method+" "+fmt.Sprint(req.Params))
			btcReply(w, req.ID, nil, -32601, "Method not found")
		}
	}
}

func firstString(p []any) (string, bool) {
	if len(p) == 0 {
		return "", false
	}
	s, ok := p[0].(string)
	return s, ok
}

// btcSweep: a send of the whole balance (or sendall) needs no change output.
func btcSweep(method string, p []any) bool {
	if method == "sendall" {
		return true
	}
	if method != "sendtoaddress" || len(p) < 2 {
		return false
	}
	amt, _ := p[1].(float64)
	sub := len(p) > 4 && p[4] == true
	return sub || amt >= MachineBTCBalance-0.0001
}
