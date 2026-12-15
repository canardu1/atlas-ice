package main

// Shares the malware-download URLs attackers try to fetch from the fake shell
// with URLhaus (abuse.ch), one anonymous submission per URL, opt-in with
// only when the operator clicks "Report to URLhaus" in a dossier.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var urlhausClient = &http.Client{Timeout: 15 * time.Second}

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

// reportURLhaus submits, on a click in the dossier, the download URLs of ip
// that were never shared: never automatically. With URLHAUS_KEY the posts
// carry the Auth-Key, otherwise they are anonymous. It returns the URLs
// URLhaus accepted.
func (b *brain) reportURLhaus(ip string) ([]string, error) {
	b.mu.Lock()
	p := b.findProfile(ip)
	if p == nil {
		b.mu.Unlock()
		return nil, errors.New("no such attacker")
	}
	day := time.Now().UTC().Format("2006-01-02")
	if b.urlhausDay != day {
		b.urlhausDay, b.urlhausN = day, 0
	}
	daily := b.cfg.URLhausDaily
	if daily <= 0 {
		daily = 100
	}
	if b.urlhausDone == nil {
		b.urlhausDone = map[string]bool{}
	}
	var todo []string
	for _, u := range p.URLs {
		if shareable(u) && !b.urlhausDone[u] && b.urlhausN+len(todo) < daily && len(todo) < 20 {
			todo = append(todo, u)
		}
	}
	key := b.cfg.URLhausKey
	b.mu.Unlock()
	if len(todo) == 0 {
		return nil, errors.New("nothing new to submit (or the daily cap is reached)")
	}

	var sent []string
	var lastErr error
	for _, u := range todo {
		if err := postURLhaus(u, key); err != nil {
			lastErr = err
			continue
		}
		sent = append(sent, u)
	}
	b.mu.Lock()
	for _, u := range sent {
		b.urlhausDone[u] = true
	}
	b.urlhausN += len(sent)
	if len(sent) > 0 {
		b.eventK(3, ip, fmt.Sprintf("reported %d dropper URL(s) to URLhaus", len(sent)), "report")
	}
	b.mu.Unlock()
	if len(sent) == 0 {
		return nil, lastErr
	}
	return sent, nil
}

// postURLhaus submits one URL; "duplicate" counts as done.
func postURLhaus(u, key string) error {
	form := url.Values{"url": {u}, "threat": {"malware_download"}}
	if key == "" {
		form.Set("anon", "1")
	}
	req, err := http.NewRequest(http.MethodPost, env("URLHAUS_URL", "https://urlhaus-api.abuse.ch/v1/submit/"), strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	if key != "" {
		req.Header.Set("Auth-Key", key)
	}
	resp, err := urlhausClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	var j struct {
		Status string `json:"query_status"`
	}
	json.Unmarshal(body, &j)
	if resp.StatusCode != 200 || (j.Status != "ok" && j.Status != "duplicate") {
		return fmt.Errorf("URLhaus answered %d %s", resp.StatusCode, cut(j.Status, 60))
	}
	return nil
}
