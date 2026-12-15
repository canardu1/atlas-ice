package main

// A fake Bitcoin Core JSON-RPC on :8332 — the classic drain-the-wallet trap.
// Any credentials are accepted (the node "forgot" rpcallowip open), but every
// login guess is logged; sendtoaddress returns a txid and trips the heist ban.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

var btcTries = &counter{m: map[string]int{}}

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
	"dumpwallet": map[string]any{"filename": "/root/.bitcoin/wallet.dat.dump"},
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
	if b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic ")); err == nil {
		n := btcTries.inc(ip)
		L.put("btc", ip, "login", fmt.Sprintf("%s (try %d)", string(b), n))
	}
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
	switch req.Method {
	case "sendtoaddress", "sendmany", "send":
		L.put("btc", ip, "heist", req.Method+" "+fmt.Sprint(req.Params))
		btcReply(w, req.ID, "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b", 0, "")
	case "dumpprivkey", "dumpwallet", "importprivkey", "signrawtransaction", "signrawtransactionwithwallet":
		L.put("btc", ip, "wallet", req.Method+" "+fmt.Sprint(req.Params))
		if req.Method == "dumpprivkey" {
			btcReply(w, req.ID, "L5oLvVnN4tTCrVXP5Q3Vr3dJ4T1uT7r3fPaKeY8Zi9jB2mWxHbVj", 0, "")
		} else if req.Method == "dumpwallet" {
			btcReply(w, req.ID, btcReads["dumpwallet"], 0, "")
		} else {
			btcReply(w, req.ID, nil, -13, "Error: Please enter the wallet passphrase with walletpassphrase first.")
		}
	case "walletpassphrase", "walletlock", "encryptwallet", "walletpassphrasechange":
		L.put("btc", ip, "unlock", req.Method+" "+fmt.Sprint(req.Params))
		btcReply(w, req.ID, nil, -15, "Error: running with an unencrypted wallet, but "+req.Method+" was called.")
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
