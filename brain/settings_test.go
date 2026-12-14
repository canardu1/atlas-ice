package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func settingsReq(b *brain, body string, hdr bool, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/settings", strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	if hdr {
		r.Header.Set("X-Atlas", "1")
	}
	w := httptest.NewRecorder()
	b.routes().ServeHTTP(w, r)
	return w
}

func TestSettingsStatusComesFromHelperFile(t *testing.T) {
	b, h := routeBrain(t, "tok")
	if w := do(h, "GET", "/api/settings", basicPW); w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) {
		t.Fatalf("no helper yet: %d %s", w.Code, w.Body)
	}
	os.WriteFile(filepath.Join(b.cfg.DataDir, "settings.json"), []byte(`{"values":{"BAN_AFTER_CMDS":"6"},"secrets":{"ABUSEIPDB_KEY":true},"result":"ok"}`), 0o644)
	w := do(h, "GET", "/api/settings", basicPW)
	var st map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &st) != nil || st["available"] != true || st["pending"] != false {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if do(h, "GET", "/api/settings", "").Code != 401 || do(h, "GET", "/api/settings?token=tok", "").Code != 401 {
		t.Fatal("settings need the dashboard password, not the report token")
	}
	if do(h, "GET", "/public/api/settings", "").Code == 200 {
		t.Fatal("no public route")
	}
}

func TestSettingsPostWritesRequest(t *testing.T) {
	b, _ := routeBrain(t, "")
	body := `{"BAN_AFTER_CMDS":"8","PUBLIC_PAGE":true,"OPEN_AI_SECRET_KEY":"sk-new-123456"}`
	if w := settingsReq(b, body, false, basicPW); w.Code != 405 {
		t.Fatalf("without X-Atlas: %d", w.Code)
	}
	if w := settingsReq(b, body, true, ""); w.Code != 401 {
		t.Fatalf("without password: %d", w.Code)
	}
	w := settingsReq(b, body, true, basicPW)
	if w.Code != 202 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.DataDir, "settings-request.json"))
	var req map[string]any
	if err != nil || json.Unmarshal(raw, &req) != nil || req["BAN_AFTER_CMDS"] != "8" || req["PUBLIC_PAGE"] != true {
		t.Fatalf("request %s %v", raw, err)
	}
	if w := settingsReq(b, `{"BAN_AFTER_CMDS":"9"}`, true, basicPW); w.Code != 409 {
		t.Fatalf("a second request while one is pending: %d", w.Code)
	}
	if w := do(b.routes(), "GET", "/api/settings", basicPW); !strings.Contains(w.Body.String(), `"pending":true`) {
		t.Fatalf("pending not shown: %s", w.Body)
	}
}

func TestSettingsPostRejectsUnknownAndOversized(t *testing.T) {
	b, _ := routeBrain(t, "")
	for _, body := range []string{`{"DASH_PASS":"x"}`, `{"ALLOWLIST":{"a":1}}`, `[1]`, `{}`, `{"AI_MODEL":"` + strings.Repeat("a", 20000) + `"}`} {
		if w := settingsReq(b, body, true, basicPW); w.Code != 400 {
			t.Fatalf("%.40s: %d", body, w.Code)
		}
	}
	if _, err := os.Stat(filepath.Join(b.cfg.DataDir, "settings-request.json")); err == nil {
		t.Fatal("a rejected request was written")
	}
}
