package main

// Settings from the dashboard. The brain runs unprivileged and never touches
// /etc/atlas-ice: it writes a request file that atlas-ice-settings.path hands to a
// root helper (scripts/settings.py), which validates it, updates the config and
// restarts the services. The helper writes settings.json with the values, which
// secrets are set (never the secrets themselves) and the result of the last apply.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

const (
	settingsRequest = "settings-request.json"
	settingsStatus  = "settings.json"
	settingsMax     = 16 << 10
)

// settingsKeys are the settings the dashboard may send; the helper checks the values.
var settingsKeys = map[string]bool{
	"AI_PROVIDER": true, "AI_MODEL": true, "ALLOWLIST": true, "BAN_AFTER_CMDS": true,
	"SHELL_ADMIT_AFTER": true, "SHELL_PASSWORD_REALISM": true, "BAN_ON_SESSION_END": true, "LURE_BAN": true, "TARPIT_BAN": true,
	"HUMAN_BAN": true, "SESSION_IDLE_MIN": true, "OUT_MAX": true, "SESSION_OUT_MAX": true,
	"PUBLIC_PAGE": true, "ABUSEIPDB_AUTO": true, "ABUSEIPDB_DAILY": true,
	"URLHAUS_KEY": true, "URLHAUS_DAILY": true, "SPAMHAUS_KEY": true, "NETCRAFT_EMAIL": true, "GALAH": true, "GALAH_DAILY": true, "GALAH_IP_DAILY": true, "GOPOT": true,
	"OPEN_AI_SECRET_KEY": true, "ABUSEIPDB_KEY": true,
	"BAIT_AWS_KEY_ID": true, "BAIT_AWS_SECRET": true, "BAIT_AI_KEY": true, "TRACK_DOMAIN": true,
}

func (b *brain) settingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("content-type", "application/json")
	req := filepath.Join(b.cfg.DataDir, settingsRequest)
	_, err := os.Lstat(req)
	pending := err == nil
	switch r.Method {
	case http.MethodGet:
		st := map[string]any{}
		raw, err := os.ReadFile(filepath.Join(b.cfg.DataDir, settingsStatus))
		if err == nil && json.Unmarshal(raw, &st) == nil {
			st["available"] = true
		} else {
			st = map[string]any{"available": false}
		}
		st["pending"] = pending
		json.NewEncoder(w).Encode(st)
	case http.MethodPost:
		// a custom header: a page on another site cannot send it without a CORS preflight we never answer
		if r.Header.Get("X-Atlas") != "1" {
			http.Error(w, `{"error":"use the dashboard"}`, http.StatusMethodNotAllowed)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, settingsMax+1))
		var in map[string]any
		if len(raw) > settingsMax || json.Unmarshal(raw, &in) != nil || len(in) == 0 {
			http.Error(w, `{"error":"send a JSON object of settings"}`, http.StatusBadRequest)
			return
		}
		for k, v := range in {
			switch v.(type) {
			case string, bool, float64:
			default:
				http.Error(w, `{"error":"invalid value"}`, http.StatusBadRequest)
				return
			}
			if !settingsKeys[k] {
				http.Error(w, `{"error":"not a setting the dashboard can change"}`, http.StatusBadRequest)
				return
			}
		}
		if pending {
			http.Error(w, `{"error":"the previous change is still being applied"}`, http.StatusConflict)
			return
		}
		out, _ := json.Marshal(in)
		tmp, err := os.CreateTemp(b.cfg.DataDir, ".settings-req-")
		if err == nil {
			_, err = io.Copy(tmp, bytes.NewReader(out))
			tmp.Chmod(0o600)
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
			if err == nil {
				err = os.Rename(tmp.Name(), req)
			}
			if err != nil {
				os.Remove(tmp.Name())
			}
		}
		if err != nil {
			http.Error(w, `{"error":"could not save the request"}`, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte(`{"ok":true}`))
	default:
		http.Error(w, `{"error":"GET or POST"}`, http.StatusMethodNotAllowed)
	}
}
