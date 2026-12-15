package main

// Shares the malware-download URLs attackers try to fetch from the fake shell
// with URLhaus (abuse.ch), one anonymous submission per URL, opt-in with
// URLHAUS_SUBMIT=true.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var urlhausClient = &http.Client{Timeout: 15 * time.Second}

type pendingURL struct {
	ip, url string
}

// shareable tells whether a URL is a real malware download worth reporting:
// http(s) with a host and a file to fetch. "ip" is the attacker that tried it,
// kept for the feed.
func shareable(u string) bool {
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Hostname() == "" {
		return false
	}
	base := pu.Path[strings.LastIndex(pu.Path, "/")+1:]
	return base != "" && len(base) < 120
}

// queueURLhaus keeps each URL once, in order. Must run under b.mu.
func (b *brain) queueURLhaus(ip, u string) {
	if !b.cfg.URLhausSubmit || !shareable(u) {
		return
	}
	if b.urlhausDone == nil {
		b.urlhausDone = map[string]bool{}
	}
	if b.urlhausDone[u] {
		return
	}
	b.urlhausDone[u] = true
	if len(b.urlhausQ) < 200 {
		b.urlhausQ = append(b.urlhausQ, pendingURL{ip, u})
	}
}

// urlhausTick posts the queued submissions slowly: at most one every few
// seconds and a daily cap, so a flood of URLs can never make us the noise.
func (b *brain) urlhausTick() {
	b.mu.Lock()
	if len(b.urlhausQ) == 0 {
		b.mu.Unlock()
		return
	}
	day := time.Now().UTC().Format("2006-01-02")
	if b.urlhausDay != day {
		b.urlhausDay, b.urlhausN = day, 0
	}
	if b.urlhausN >= b.cfg.URLhausDaily {
		b.mu.Unlock()
		return
	}
	next := b.urlhausQ[0]
	b.urlhausQ = b.urlhausQ[1:]
	b.urlhausN++
	b.mu.Unlock()

	form := url.Values{"url": {next.url}, "threat": {"malware_download"}, "anon": {"1"}}
	resp, err := urlhausClient.PostForm(env("URLHAUS_URL", "https://urlhaus-api.abuse.ch/v1/submit/"), form)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	var j struct {
		Status string `json:"query_status"`
	}
	json.Unmarshal(body, &j)
	if resp.StatusCode == 200 && (j.Status == "ok" || j.Status == "duplicate") {
		b.mu.Lock()
		pu, _ := url.Parse(next.url)
		b.eventK(3, next.ip, "reported dropper URL "+cut(pu.Hostname(), 40)+" to URLhaus", "report")
		b.mu.Unlock()
	}
}
