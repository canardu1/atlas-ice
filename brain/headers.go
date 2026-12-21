package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
)

// The pages show text written by attackers. It is escaped before it reaches the
// DOM; these headers are the second line: if one string ever slipped through,
// the browser would still refuse to run it.

var (
	reInlineScript  = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	reOutsideScript = regexp.MustCompile(`<script[^>]*\ssrc="(https://[^"]+)"`)
)

// pageCSP builds the Content-Security-Policy of one embedded page. Scripts are
// allowed one by one: inline blocks by hash, outside files by full URL (a whole
// CDN host would let in anything it serves). Inline styles stay allowed: the
// pages colour elements with style="…". Only a public page may be framed.
func pageCSP(page []byte, public bool) string {
	scripts := []string{}
	for _, m := range reInlineScript.FindAllSubmatch(page, -1) {
		sum := sha256.Sum256(m[1])
		scripts = append(scripts, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	for _, m := range reOutsideScript.FindAllSubmatch(page, -1) {
		scripts = append(scripts, string(m[1]))
	}
	if len(scripts) == 0 {
		scripts = []string{"'none'"}
	}
	d := []string{
		"default-src 'none'",
		"script-src " + strings.Join(scripts, " "),
		"style-src 'unsafe-inline' https://fonts.googleapis.com",
		"font-src https://fonts.gstatic.com",
		"img-src 'self' data:",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'none'",
	}
	if !public {
		d = append(d, "frame-ancestors 'none'")
	}
	return strings.Join(d, "; ")
}

// servePage serves one embedded page with its policy, computed once.
func servePage(page []byte, public bool) http.HandlerFunc {
	csp := pageCSP(page, public)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", csp)
		w.Write(page)
	}
}

// safeHeaders goes on every answer, errors included.
func safeHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}
