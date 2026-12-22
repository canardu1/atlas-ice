package main

// Two more decoys: a WebLogic admin console (the single most-scanned exploit
// surface on the internet) and an Apache Pulsar admin API (where an open
// function upload is instant code execution). Both are too big and too weird
// to sit on the shared web port, so each gets its own.

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ---------- WebLogic console ----------

var wlTries = &counter{m: map[string]int{}}

// What the CVE-2017-10271 / CVE-2020-14882 scanners send: double-encoded
// traversal into console.portal, the wls-wsat XMLDecoder endpoints, the
// uddiexplorer SSRF helper and internal pages.
var reWLExploit = regexp.MustCompile(`(?i)%252e|%2e%2e|\.\.|console\.portal|wls-wsat|bea_wls|uddiexplorer|console/css/|console/images/`)

const wlLogin = `<!DOCTYPE html><html><head><title>Oracle WebLogic Server Administration Console</title></head>
<body><h1>Oracle WebLogic Server</h1>
<form method="post" action="/console/j_security_check">
Username <input name="j_username"><br>Password <input name="j_password" type="password"><br>
<input type="submit" value="Login"></form>
<center><i>Version 12.2.1.4.0</i></center></body></html>`

const wlDenied = `<html><body><b>Access Denied</b><br>Authentication for user was denied.<br>Please verify that you have correctly entered your credentials.</body></html>`

func weblogic(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	p := r.URL.Path
	w.Header().Set("Server", "WebLogic Server 12.2.1.4.0")
	w.Header().Set("X-Powered-By", "Servlet/3.1 JSP/2.3")
	switch {
	case reWLExploit.MatchString(r.URL.EscapedPath()):
		// an exploit probe: keep it busy with a slow generic error
		L.put("weblogic", ip, "exploit", r.URL.EscapedPath())
		w.WriteHeader(http.StatusNotFound)
		drip(w, "<html><body><h1>Error 404--Not Found</h1><hr><i>From RFC 2068 <i>Hypertext Transfer Protocol -- HTTP/1.1</i></i></body></html>", 8, 250*time.Millisecond)
	case p == "/" || p == "/console" || p == "/console/":
		L.put("weblogic", ip, "probe", p)
		http.Redirect(w, r, "/console/login/LoginForm.jsp", http.StatusFound)
	case strings.HasPrefix(p, "/console/login/"):
		L.put("weblogic", ip, "probe", p)
		io.WriteString(w, wlLogin)
	case p == "/console/j_security_check" && r.Method == http.MethodPost:
		r.ParseForm()
		n := wlTries.inc(ip)
		L.put("weblogic", ip, "login", fmt.Sprintf("%s / %s (try %d)", r.PostForm.Get("j_username"), r.PostForm.Get("j_password"), n))
		drip(w, wlDenied, 1, time.Second) // one byte a second: minutes per guess
	default:
		L.put("weblogic", ip, "probe", p)
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html><body><h1>Error 404--Not Found</h1><hr><i>From RFC 2068 <i>Hypertext Transfer Protocol -- HTTP/1.1</i></i></body></html>")
	}
}

// ---------- Apache Pulsar admin API ----------

// What an open /admin/v2 answers: one cluster, one tenant, one namespace —
// enough to convince a scanner the box is real and reachable.
var pulsarLists = map[string]string{
	"clusters":        `["` + MachineHostname + `"]`,
	"tenants":         `["public","pulsar"]`,
	"namespaces":      `["public/default"]`,
	"topics":          `[]`,
	"functions":       `["invoice-export","archive-sync"]`,
	"sinks":           `[]`,
	"sources":         `[]`,
	"broker-stats":    `{"topics":2,"subscriptions":4,"producers":2,"consumers":3}`,
	"resource-quotas": `{"msgRateIn":0.0,"msgRateOut":0.0,"bandwidthIn":0.0,"bandwidthOut":0.0,"memory":0.0,"dynamic":true}`,
	"brokers":         `["` + MachineHostname + `.office.lan"]`,
	"pulsar":          `["` + MachineHostname + `.office.lan"]`,
	"bookies":         `{"bookies":[{"bookieId":"` + MachineHostname + `.office.lan:3181"}]}`,
	"load-report":     `{"bandwidthIn":{"limit":524288000,"usage":0.0},"bandwidthOut":{"limit":524288000,"usage":0.0},"cpu":{"limit":6400.0,"usage":0.03},"memory":{"limit":264241152,"usage":14.2},"bundleStats":{}}`,
}

// The Pulsar resource kind is the segment after /admin/v2/ — it decides both
// the canned answer and what the attacker touched.
func pulsarKind(p string) string {
	rest := strings.TrimPrefix(p, "/admin/v2/")
	if rest == p {
		return ""
	}
	kind, _, _ := strings.Cut(rest, "/")
	return kind
}

// pulsarLures is the whole port: the web bait first, then the Pulsar API.
func pulsarLures(on map[string]bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !webBait(on, w, r) {
			pulsar(w, r)
		}
	})
}

func pulsar(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	p := r.URL.Path
	w.Header().Set("Server", "Jetty(9.4.51.v20230217)")
	w.Header().Set("Content-Type", "application/json")
	if p == "/metrics" {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(w, `# HELP pulsar_topics_count Total number of topics
# TYPE pulsar_topics_count gauge
pulsar_topics_count{cluster="%s"} 2
# HELP jvm_memory_bytes_used Used bytes of a given JVM memory area.
# TYPE jvm_memory_bytes_used gauge
jvm_memory_bytes_used{area="heap"} 3.86e+10
jvm_memory_bytes_used{area="nonheap"} 4.1e+08
`, MachineHostname)
		return
	}
	kind := pulsarKind(p)
	switch {
	case kind == "":
		L.put("pulsar", ip, "probe", p)
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"reason":"Unknown endpoint"}`)
	case r.Method == http.MethodGet:
		L.put("pulsar", ip, "list", kind+" "+strings.TrimPrefix(p, "/admin/v2/"+kind))
		body := pulsarLists[kind]
		if body == "" {
			body = `{"reason":"` + kind + ` does not exist"}`
			w.WriteHeader(http.StatusNotFound)
		}
		io.WriteString(w, body)
	case r.Method == http.MethodDelete:
		L.put("pulsar", ip, "delete", p)
		w.WriteHeader(http.StatusNoContent)
	default:
		// PUT/POST: a function upload is code execution; anything else is a
		// config change. Both are worth a ban, but the upload is the find.
		if kind == "functions" || kind == "sinks" || kind == "sources" {
			L.put("pulsar", ip, "upload", r.Method+" "+p)
			io.WriteString(w, `{"tenant":"public","namespace":"default","status":"created"}`)
			return
		}
		L.put("pulsar", ip, "write", r.Method+" "+p)
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---------- /health on the web port ----------

// Bots map what runs on a box through /health, /healthz and the Spring
// Actuator paths. Answer like the billing app the rest of the story implies
// (MariaDB, Redis, disk space) so recon bots see a juicy, consistent host.
// /health itself belongs to the MCP trap (its answer is MCP-shaped); it logs
// "web/health" too. These variants are always the health decoy's.
var healthPaths = map[string]bool{
	"/healthz":                   true,
	"/status":                    true,
	"/actuator/health":           true,
	"/actuator/health/liveness":  true,
	"/actuator/health/readiness": true,
	"/-/healthy":                 true,
	"/_health":                   true,
	"/api/health":                true,
	"/readyz":                    true,
}

func healthCheck(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	L.put("web", ip, "health", r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"status":"UP","components":{"db":{"status":"UP","details":{"database":"MariaDB","result":1,"validationQuery":"isValid()"}},"diskSpace":{"status":"UP","details":{"total":%d,"free":%d,"threshold":10485760,"path":"/srv/invoices","exists":true}},"ping":{"status":"UP"},"redis":{"status":"UP","details":{"version":"6.2.7"}},"livenessState":{"status":"UP"},"readinessState":{"status":"UP"}}}`,
		int64(16<<40)-42<<30, 15<<40) // 16 TB array, mostly free — a big box to park a botnet on
}
