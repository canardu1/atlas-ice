package main

import (
	"testing"
	"time"
)

// A real galah event log line (docs/EXAMPLES.md), trimmed.
const galahHit = `{"eventTime":"2025-04-21T02:28:43.583386+01:00","httpRequest":{"body":"","bodySha256":"e3b0","headers":{"User-Agent":"curl/8.7.1"},"method":"POST","protocolVersion":"HTTP/1.1","request":"/HNAP1/","sessionID":"1745198923587092000_qHLNEPBNPrH6qw==","userAgent":"curl/8.7.1"},"httpResponse":{"headers":{"Server":"TP-LINK HTTP Server/1.0"}},"level":"info","msg":"successfulResponse","port":"8888","responseMetadata":{"generationSource":"llm"},"sensorName":"edge","srcHost":"edge","srcIP":"8.8.4.4","srcPort":"51122","tags":[]}`

const galahSuricata = `{"eventTime":"2025-04-21T03:11:02.1+01:00","httpRequest":{"method":"GET","request":"/cgi-bin/.%2e/.%2e/.%2e/bin/sh","sessionID":"s2","userAgent":"masscan/1.3"},"level":"info","msg":"successfulResponse","port":"8888","srcIP":"9.9.9.9","srcPort":"61000","suricataMatches":[{"sid":"2024719","msg":"ET WEB_SERVER Possible CVE-2021-41773 Path Traversal"}]}`

const galahFailed = `{"eventTime":"2025-04-21T04:00:00Z","httpRequest":{"method":"GET","request":"/wp-login.php","sessionID":"s3","userAgent":"zgrab"},"level":"error","msg":"failedResponse","port":"8888","srcIP":"8.8.4.4","srcPort":"2222"}`

// go-pot zap access log lines (mode "end", default fields).
const gopotHTMLEnd = `{"level":"info","ts":1745199000.5,"caller":"http/logging.go:99","msg":"access","id":"d1f2","src_ip":"7.7.7.7","method":"GET","path":"/deploy.json","qs":"key=1","duration":"2m45.812s","phase":"end","type":"http"}`

const gopotHTTPStart = `{"level":"info","ts":1745199000.1,"caller":"http/logging.go:80","msg":"access","id":"d1f2","src_ip":"7.7.7.7","method":"GET","path":"/deploy.json","phase":"start","type":"http"}`

// go-pot FTP command log: one line per action on the fake filesystem.
func gopotFTP(cmd, fields string) string {
	return `{"level":"info","ts":1745199100,"caller":"ftp/logger.go:50","msg":"` + cmd + `","type":"ftp","command":"` + cmd + `","src_host":"7.7.7.7","id":"cl1"` + fields + `}`
}

func TestGalahParse(t *testing.T) {
	b := testBrain(t)
	b.onGalah("not json")
	b.onGalah(`{"msg":"successfulResponse"}`) // no srcIP
	if len(b.S.Feed) != 0 || b.S.Profiles["8.8.4.4"] != nil {
		t.Fatal("garbage lines leaked into the feed")
	}
	b.onGalah(galahHit)
	b.onGalah(galahHit) // same request again: hits count, but no second feed entry
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles["8.8.4.4"]
	if p == nil || p.Galah != 2 {
		t.Fatalf("profile %+v", p)
	}
	if len(p.GalahPaths) != 1 || p.GalahPaths[0] != "POST /HNAP1/" {
		t.Fatalf("paths %v", p.GalahPaths)
	}
	if b.wk.Traps["galah"] == nil || b.wk.Traps["galah"].Hits != 2 {
		t.Fatalf("week %+v", b.wk.Traps)
	}
	if b.S.Decoys["galah"] == nil || b.S.Decoys["galah"].Hits != 2 || b.S.Decoys["galah"].Big != 2 {
		t.Fatalf("decoy %+v", b.S.Decoys["galah"])
	}
	if !p.Tags["squatter"] {
		t.Fatal("a POST did not tag the attacker as a squatter")
	}
	n := 0
	for _, e := range b.S.Feed {
		if e.IP == "8.8.4.4" {
			n++
		}
	}
	if n != 2 { // "found the LLM honeypot" + the new path
		t.Fatalf("feed %d entries for one request", n)
	}
}

func TestGalahFailedAndBody(t *testing.T) {
	b := testBrain(t)
	body := `{"eventTime":"t","httpRequest":{"method":"POST","request":"/xmlrpc.php","body":"<?xml user@evil.example http://evil.example/x>","sessionID":"s4"},"level":"error","msg":"failedResponse","port":"8888","srcIP":"8.8.4.4"}`
	b.onGalah(galahFailed)
	b.onGalah(body)
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles["8.8.4.4"]
	if p == nil || p.Galah != 2 || len(p.GalahPaths) != 2 {
		t.Fatalf("profile %+v", p)
	}
	// the body feeds the IOC extractor like a shell command would
	if len(p.Emails) != 1 || p.Emails[0] != "user@evil.example" {
		t.Fatalf("emails %v", p.Emails)
	}
	if len(p.URLs) == 0 {
		t.Fatal("download URL in the request body was not collected")
	}
}

func TestGalahSuricataBans(t *testing.T) {
	b := testBrain(t)
	b.cfg.LureBan = true
	b.onGalah(galahSuricata)
	waitFor(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.wk.Traps["galah"] != nil && b.wk.Traps["galah"].Bans == 1
	})
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.S.Profiles["9.9.9.9"]; p == nil || !p.Tags["dropper"] {
		t.Fatalf("profile %+v", b.S.Profiles["9.9.9.9"])
	}
	if b.S.Decoys["galah"].Big == 0 {
		t.Fatal("suricata hit not marked big on the tile")
	}
}

func TestGoPotParse(t *testing.T) {
	b := testBrain(t)
	b.onGoPot("nope")
	b.onGoPot(`{"level":"info","msg":"startup"}`)
	if len(b.S.Feed) != 0 {
		t.Fatal("garbage lines leaked into the feed")
	}
	b.onGoPot(gopotHTTPStart) // the start phase must not double-count
	b.onGoPot(gopotHTMLEnd)
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles["7.7.7.7"]
	if p == nil || p.GoPot != 1 {
		t.Fatalf("profile %+v", p)
	}
	if p.GoPotHeld < 165 || p.GoPotHeld > 166 {
		t.Fatalf("held %v", p.GoPotHeld)
	}
	if b.wk.Traps["gopot"] == nil || b.wk.Traps["gopot"].Hits != 1 {
		t.Fatalf("week %+v", b.wk.Traps)
	}
	if b.S.Decoys["gopot"] == nil || b.S.Decoys["gopot"].Big != 1 {
		t.Fatalf("decoy %+v", b.S.Decoys["gopot"])
	}
}

func TestGoPotFTP(t *testing.T) {
	b := testBrain(t)
	b.cfg.LureBan = true
	b.onGoPot(gopotFTP("client_connected", ""))
	b.onGoPot(gopotFTP("auth_user", `,"client_ip":"7.7.7.7","user":"backup","pass":"backup123"`))
	b.onGoPot(gopotFTP("open_file", `,"path":"/backups/prod-secrets.json"`))
	b.onGoPot(gopotFTP("create_file", `,"path":"/tmp/miner.sh"`))
	waitFor(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.wk.Traps["gopot"] != nil && b.wk.Traps["gopot"].Bans == 1
	})
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.S.Profiles["7.7.7.7"]
	if p == nil || p.Logins != 1 || len(p.Passwords) != 1 || p.Passwords[0] != "backup / backup123" {
		t.Fatalf("profile %+v", p)
	}
	if b.wk.Logins["backup / backup123"] != 1 {
		t.Fatalf("weekly logins %v", b.wk.Logins)
	}
	if !p.Tags["dropper"] || len(p.Payloads) == 0 {
		t.Fatal("the FTP upload was not treated as a drop")
	}
}

func TestGalahOnlyCounts(t *testing.T) {
	b := testBrain(t)
	b.cfg.LureBan = true
	// plain GET browsing never bans, even with LURE_BAN on
	b.onGalah(galahFailed)
	b.onGoPot(gopotHTMLEnd)
	time.Sleep(50 * time.Millisecond)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wk.Bans != 0 {
		t.Fatalf("reads banned someone: %d", b.wk.Bans)
	}
}
