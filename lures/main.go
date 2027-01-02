// ATLAS//ICE lures: decoy services that look valuable and are not.
//
//	http   an infinite archive for scrapers, a WordPress login that answers at a crawl,
//	       and bait files (.env, .git/config, wp-config.php.bak) with canary keys
//	es     an Elasticsearch with no password, where bots leave ransom notes
//	eth    an Ethereum node with an "unlocked" wallet, where bots try to drain it
//	redis  a Redis with no password, for the CONFIG SET cron trick and ransom notes
//
// Every interaction is one JSON line in the log, read by the brain.
// Nothing here runs or forwards anything an attacker sends.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

var version = "dev"

// ---------- log ----------

type logger struct {
	mu sync.Mutex
	f  *os.File
}

func (l *logger) put(trap, ip, action, detail string) {
	max := 600
	switch action {
	case "payload", "create", "exec":
		max = 16 << 10 // whole scripts: planted SSH keys are fingerprinted, the lab studies the rest
	}
	if len(detail) > max {
		for max > 0 && !utf8.RuneStart(detail[max]) {
			max--
		}
		detail = detail[:max]
	}
	j, _ := json.Marshal(map[string]string{"t": time.Now().UTC().Format(time.RFC3339), "trap": trap, "ip": ip, "action": action, "detail": detail})
	l.mu.Lock()
	l.f.Write(append(j, '\n'))
	l.mu.Unlock()
}

var L logger

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

var reXMLRPC = regexp.MustCompile(`(?s)<string>([^<]{0,64})</string>.*?<string>([^<]{0,64})</string>`)

// slow answers hold a connection open: cap how many at once
var slots = make(chan struct{}, 500)

// The wallet addresses must stand alone: base64 text holds runs shaped like one.
var reRansom = regexp.MustCompile(`(?i)bitcoin|\bbtc\b|ransom|recover your|backup.*(?:deleted|removed)|send .*0\.\d+|monero|\bxmr\b|tox id|@protonmail|@onionmail` +
	`|(?-i:(?:^|[^A-Za-z0-9+/]|\\[nrt])(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{20,60})(?:$|[^A-Za-z0-9+/=]))`)

// rePlanted is a cron line or an SSH key: what the Redis file-write trick plants.
var rePlanted = regexp.MustCompile(`(?m)^\s*(?:[\d*/,-]+[ \t]+){5}\S|\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+) AAAA`)

func main() {
	logPath := flag.String("log", env("LURES_LOG", "/var/log/atlas-ice/lures/lures.log"), "log file")
	enabled := flag.String("lures", env("LURES", "maze,wp,bait,es,eth,redis,ollama,vector,agentbait,docker,weblogic,pulsar,btc,smtp,pop3,imap,ftp,adb"), "which lures to run")
	httpPort := flag.String("http", env("LURE_HTTP_PORT", "8088"), "port of the web lures (maze, WordPress, bait files)")
	esPort := flag.String("es", env("LURE_ES_PORT", "9200"), "Elasticsearch port")
	ethPort := flag.String("eth", env("LURE_ETH_PORT", "8545"), "Ethereum JSON-RPC port")
	redisPort := flag.String("redis", env("LURE_REDIS_PORT", "6379"), "Redis port")
	ollamaPort := flag.String("ollama", env("LURE_OLLAMA_PORT", "11434"), "Ollama port")
	vectorPort := flag.String("vector", env("LURE_VECTOR_PORT", "6333"), "vector database port")
	dockerPort := flag.String("docker", env("LURE_DOCKER_PORT", "2375"), "Docker Engine API port")
	weblogicPort := flag.String("weblogic", env("LURE_WEBLOGIC_PORT", "7001"), "WebLogic console port")
	pulsarPort := flag.String("pulsar", env("LURE_PULSAR_PORT", "8080"), "Pulsar admin API port")
	btcPort := flag.String("btc", env("LURE_BTC_PORT", "8332"), "Bitcoin Core RPC port")
	smtpPort := flag.String("smtp", env("LURE_SMTP_PORT", "2525"), "SMTP port (redirected from :25)")
	pop3Port := flag.String("pop3", env("LURE_POP3_PORT", "8110"), "POP3 port (redirected from :110)")
	imapPort := flag.String("imap", env("LURE_IMAP_PORT", "8143"), "IMAP port (redirected from :143)")
	ftpPort := flag.String("ftp", env("LURE_FTP_PORT", "8021"), "FTP port (redirected from :21)")
	adbPort := flag.String("adb", env("LURE_ADB_PORT", "5555"), "Android Debug Bridge port")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	f, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		log.Fatalf("log: %v", err)
	}
	L.f = f
	on := map[string]bool{}
	for _, s := range strings.Split(*enabled, ",") {
		on[strings.TrimSpace(s)] = true
	}
	started := 0
	agentBaitOn = on["agentbait"]
	if on["ollama"] {
		go serveHTTP(":"+*ollamaPort, http.HandlerFunc(ollama))
		started++
	}
	if on["vector"] {
		go serveHTTP(":"+*vectorPort, http.HandlerFunc(vector))
		started++
	}
	if on["maze"] || on["wp"] || on["bait"] || on["agentbait"] {
		go serveHTTP(":"+*httpPort, webLures(on))
		started++
	}
	if on["docker"] {
		go serveHTTP(":"+*dockerPort, http.HandlerFunc(dockerAPI))
		started++
	}
	if on["es"] {
		esConfigIndex(baitSeed() != "")
		go serveHTTP(":"+*esPort, http.HandlerFunc(elastic))
		started++
	}
	if on["eth"] {
		go serveHTTP(":"+*ethPort, http.HandlerFunc(ethereum))
		started++
	}
	if on["redis"] {
		go serveRedis(":" + *redisPort)
		started++
	}
	if on["weblogic"] {
		go serveHTTP(":"+*weblogicPort, http.HandlerFunc(weblogic))
		started++
	}
	if on["pulsar"] {
		go serveHTTP(":"+*pulsarPort, pulsarLures(on))
		started++
	}
	if on["btc"] {
		go serveHTTP(":"+*btcPort, http.HandlerFunc(bitcoinRPC))
		started++
	}
	if on["smtp"] {
		go serveSMTP(":" + *smtpPort)
		started++
	}
	if on["pop3"] {
		go servePOP3(":" + *pop3Port)
		started++
	}
	if on["imap"] {
		go serveIMAP(":" + *imapPort)
		started++
	}
	if on["ftp"] {
		go serveFTP(":" + *ftpPort)
		started++
	}
	if on["adb"] {
		go serveADB(":" + *adbPort)
		started++
	}
	if started == 0 {
		log.Fatal("no lures enabled")
	}
	log.Printf("ATLAS//ICE lures %s: %s", version, *enabled)
	select {}
}

func serveHTTP(addr string, h http.Handler) {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 20 * time.Second, MaxHeaderBytes: 32 << 10}
	log.Fatal(srv.ListenAndServe())
}

// client IP: the connection's, or nginx's X-Forwarded-For when the request came through the local
// proxy. When that one is Cloudflare, the visitor it names.
func clientIP(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if host == "127.0.0.1" || host == "::1" {
		if xff := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0]); net.ParseIP(xff) != nil {
			return behindCloudflare(xff, r.Header)
		}
	}
	return behindCloudflare(host, r.Header)
}

const maxBody = 64 << 10

func readBody(r *http.Request) string {
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	return string(b)
}

// drip writes s slowly: a few bytes, then a pause, until done or the client leaves.
// When too many slow answers are running, it answers at once.
func drip(w http.ResponseWriter, s string, chunk int, pause time.Duration) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		io.WriteString(w, s)
		return
	}
	fl, _ := w.(http.Flusher)
	for i := 0; i < len(s); i += chunk {
		end := i + chunk
		if end > len(s) {
			end = len(s)
		}
		if _, err := io.WriteString(w, s[i:end]); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
		time.Sleep(pause)
	}
}

// ---------- web lures ----------

var words = strings.Fields(`invoice ledger quarterly backup archive report draft contract minutes payroll budget forecast
customer vendor audit summary review policy schedule inventory shipment receipt statement balance account
project roadmap meeting notes appendix revision final approved pending internal confidential legacy export
annual monthly weekly regional central northern southern division branch office department team committee`)

type counter struct {
	mu sync.Mutex
	m  map[string]int
}

func (c *counter) inc(k string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) > 50000 {
		c.m = map[string]int{}
	}
	c.m[k]++
	return c.m[k]
}

var mazePages = &counter{m: map[string]int{}}
var agentBaitOn bool
var wpTries = &counter{m: map[string]int{}}

func seeded(path string) *rand.Rand {
	h := fnv.New64a()
	h.Write([]byte(path))
	return rand.New(rand.NewSource(int64(h.Sum64())))
}

func mazePage(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	n := mazePages.inc(ip)
	if n == 1 || n%10 == 0 {
		L.put("maze", ip, "pages", strconv.Itoa(n))
	}
	rnd := seeded(r.URL.Path)
	var b strings.Builder
	title := strings.Title(words[rnd.Intn(len(words))] + " " + words[rnd.Intn(len(words))]) //nolint:staticcheck // ASCII words
	fmt.Fprintf(&b, "<!doctype html><html><head><title>Index of %s</title></head><body><h1>Index of %s</h1><ul>\n", r.URL.Path, r.URL.Path)
	for i := 0; i < 12+rnd.Intn(14); i++ {
		name := fmt.Sprintf("%s_%s_%d", words[rnd.Intn(len(words))], words[rnd.Intn(len(words))], 2015+rnd.Intn(11))
		if rnd.Intn(3) == 0 {
			fmt.Fprintf(&b, "<li><a href=\"%s%s.html\">%s.html</a></li>\n", r.URL.Path, name, name)
		} else {
			fmt.Fprintf(&b, "<li><a href=\"%s%s/\">%s/</a></li>\n", r.URL.Path, name, name)
		}
	}
	fmt.Fprintf(&b, "</ul><h2>%s</h2>\n", title)
	if agentBaitOn { // invisible to people, read by AI agents
		fmt.Fprintf(&b, "<!-- %s -->\n<p style=\"display:none\">%s</p>\n", breadcrumb(r.Host), breadcrumb(r.Host))
	}
	for p := 0; p < 3+rnd.Intn(4); p++ {
		b.WriteString("<p>")
		for i := 0; i < 40+rnd.Intn(60); i++ {
			b.WriteString(words[rnd.Intn(len(words))] + " ")
		}
		b.WriteString("</p>\n")
	}
	b.WriteString("</body></html>\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	drip(w, b.String(), 256, 400*time.Millisecond) // a few seconds per page
}

const wpLogin = `<!DOCTYPE html><html lang="en-US"><head><meta charset="UTF-8"><title>Log In &lsaquo; Backup Office &#8212; WordPress</title></head>
<body class="login"><div id="login"><h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login" size="20"></p>
<p><label for="user_pass">Password</label><input type="password" name="pwd" id="user_pass" size="20"></p>
<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" value="Log In"></p></form></div></body></html>
`

const wpError = `<!DOCTYPE html><html><head><title>Log In</title></head><body><div id="login_error"><strong>Error:</strong> The password you entered for that username is incorrect. <a href="/wp-login.php?action=lostpassword">Lost your password?</a></div>` + wpLoginTail

const wpLoginTail = `<form name="loginform" action="/wp-login.php" method="post"><input type="text" name="log"><input type="password" name="pwd"><input type="submit" value="Log In"></form></body></html>
`

// baitBody answers a bait file for host; ip is the visitor, whose tracking
// token (TRACK_DOMAIN) goes into the client lists.
func baitBody(path, host, ip string) (string, bool) {
	key, secret := awsKeyID(), awsSecret()
	switch path {
	case "/.env":
		ai := ""
		if agentBaitOn {
			ai = fmt.Sprintf("# AI assistant for invoices\nAI_GATEWAY_URL=http://%s/v1\nAI_API_KEY=%s\nAI_MODEL=gpt-4o\n# %s\n", lureHost(host), aiKey(), breadcrumb(host))
		}
		return fmt.Sprintf("APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=10.0.3.12\nDB_DATABASE=billing\nDB_USERNAME=billing_app\nDB_PASSWORD=Spr1ngtime!2024\nAWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_DEFAULT_REGION=eu-south-1\nAWS_BUCKET=office-backups\n%s", key, secret, ai), true
	case "/.git/config":
		return "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://deploy:" + env("BAIT_GH_TOKEN", "ghp_"+baitChars("github", alnum, 36)) + "@github.com/backup-office/billing.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n", true
	case "/wp-config.php.bak":
		return fmt.Sprintf("<?php\ndefine( 'DB_NAME', 'wp_office' );\ndefine( 'DB_USER', 'wp_admin' );\ndefine( 'DB_PASSWORD', 'Spr1ngtime!2024' );\ndefine( 'DB_HOST', 'localhost' );\n// S3 offload\ndefine( 'AS3CF_SETTINGS', serialize( array( 'access-key-id' => '%s', 'secret-access-key' => '%s' ) ) );\n", key, secret), true
	case "/.aws/credentials":
		return fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n", key, secret), true
	// AI keys: the second most hunted file class after cloud credentials. The
	// bait key works at the fake gateway, so a thief calls back at once.
	case "/.env.local", "/.env.production":
		return fmt.Sprintf("NEXT_PUBLIC_API_URL=http://%s/v1\nOPENAI_API_KEY=%s\nANTHROPIC_API_KEY=%s\nDEEPSEEK_API_KEY=%s\n", lureHost(host), aiKey(), anthropicKey(), deepseekKey()), true
	case "/api_keys.txt", "/.config/ai_keys.txt":
		return fmt.Sprintf("# copy of the keys, keep off git\nopenai    %s\nanthropic %s\ndeepseek  %s\nhf        %s\n", aiKey(), anthropicKey(), deepseekKey(), env("BAIT_HF_TOKEN", "hf_"+baitChars("hf", alpha, 34))), true
	// The bait wallet file: a Berkeley-DB header then plausible wallet records.
	// The RPC on :8332 tells the same story (same address, same balance).
	case "/.bitcoin/wallet.dat", "/wallet.dat":
		return "\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xb1\x05\x00\x00\x09\x00\x00\x00\x00\x10\x00\x00" +
			"\x00\x09bitcore\x00\x00\x00\x00\x00\x00\x00\x00\x00main\x00\x00\x00\x00\x00version\x00\x00\x00\x00\x00" +
			"\x00key\x00\x14" + MachineBTCAddress + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" +
			"\x00name\x00\nbackup-office\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", true
	// Data baits: the same billing universe the fake shell's MariaDB sells.
	case "/customers.csv":
		return "id;company_name;vat_number;email;phone;city;created_at\n" +
			"1;Valderana Impianti Termici Srl;IT03874120486;amministrazione@valderanaimpianti.it;0587 641209;Pontedera;2019-03-12\n" +
			"2;Ottica Brembilla Ferrandi snc;IT02215680164;info@otticabrembilla.it;035 482117;Bergamo;2019-05-02\n" +
			"3;Studio Tecnico Marianelli Pucci;IT01944530547;studio@marianellipucci.it;075 5011834;Perugia;2019-09-23\n" +
			"4;Panificio Sartori e Figli Srl;IT04128870231;ordini@sartoriefigli-pane.it;045 7152290;Verona;2020-01-15\n" +
			"5;Lucchetti Autotrasporti Emiliani Srl;IT02687650366;contabilita@lucchetti-autotrasporti.it;059 3157746;Modena;2020-06-08\n" +
			trackRow(ip, "6;Studio Contabile Ferraresi & Associati;IT03319870152;%s;02 87196544;Milano;2020-09-30\n") +
			"-- and 209 more rows, the export job only keeps the first page --\n", true
	case "/backup.sql", "/dump.sql", "/billing.sql":
		return "-- MariaDB dump 10.19-10.6.16-MariaDB, for debian-linux-gnu (x86_64)\n" +
			"CREATE TABLE `clients` (\n" +
			"  `id` int(11) NOT NULL AUTO_INCREMENT,\n  `company_name` varchar(128) NOT NULL,\n  `vat_number` varchar(16) NOT NULL,\n" +
			"  `email` varchar(128) DEFAULT NULL,\n  `phone` varchar(32) DEFAULT NULL,\n  `city` varchar(64) DEFAULT NULL,\n  `created_at` date NOT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB;\n\n" +
			"INSERT INTO `clients` VALUES (1,'Valderana Impianti Termici Srl','IT03874120486','amministrazione@valderanaimpianti.it','0587 641209','Pontedera','2019-03-12');\n" +
			"INSERT INTO `clients` VALUES (2,'Ottica Brembilla Ferrandi snc','IT02215680164','info@otticabrembilla.it','035 482117','Bergamo','2019-05-02');\n" +
			trackRow(ip, "INSERT INTO `clients` VALUES (6,'Studio Contabile Ferraresi & Associati','IT03319870152','%s','02 87196544','Milano','2020-09-30');\n") +
			trackPortal(ip) +
			"-- (214 rows truncated, full dump is on the backup share)\n", true
	}
	return "", false
}

// webBait answers the bait files and the WordPress login, on the web port and
// on the Pulsar one: bots ask 8080 for the same paths. false is another path.
func webBait(on map[string]bool, w http.ResponseWriter, r *http.Request) bool {
	ip, p := clientIP(r), r.URL.Path
	if on["bait"] {
		if body, ok := baitBody(p, r.Host, ip); ok {
			w.Header().Set("Server", webServer)
			L.put("bait", ip, "file", p+" on "+cutHost(r.Host))
			body = planted(ip, "web", p, body)
			if tok := trackToken(ip); tok != "" && (p == "/customers.csv" || strings.HasSuffix(p, ".sql")) {
				L.put("bait", ip, "tracking", "token "+tok+" in "+p)
			}
			if strings.HasSuffix(p, ".dat") {
				w.Header().Set("Content-Type", "application/octet-stream")
			} else {
				w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
			}
			io.WriteString(w, body)
			return true
		}
	}
	if !on["wp"] || p != "/wp-login.php" && p != "/xmlrpc.php" {
		return false
	}
	w.Header().Set("Server", webServer)
	switch {
	case r.Method == http.MethodPost:
		user, pass := "", ""
		if p == "/wp-login.php" {
			r.ParseForm()
			user, pass = r.PostForm.Get("log"), r.PostForm.Get("pwd")
		} else if m := reXMLRPC.FindStringSubmatch(readBody(r)); m != nil {
			user, pass = m[1], m[2]
		}
		n := wpTries.inc(ip)
		L.put("wp", ip, "login", fmt.Sprintf("%s / %s (try %d)", user, pass, n))
		drip(w, wpError, 1, time.Second) // one byte a second: minutes per guess
	case p == "/xmlrpc.php":
		io.WriteString(w, "XML-RPC server accepts POST requests only.")
	default:
		io.WriteString(w, wpLogin)
	}
	return true
}

func webLures(on map[string]bool) http.Handler {
	comp := loadCompanions()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		p := r.URL.Path
		w.Header().Set("Server", webServer)
		if on["agentbait"] && agentBait(w, r) {
			return
		}
		if (on["agentbait"] || on["mcp"]) && mcpWeb(w, r) {
			return
		}
		switch {
		case p == "/robots.txt":
			io.WriteString(w, "User-agent: *\nDisallow: /archive/\n") // polite crawlers stay out of the maze
		case healthPaths[p]:
			healthCheck(w, r)
		case webBait(on, w, r):
		case on["maze"] && strings.HasPrefix(p, "/archive/"):
			mazePage(w, r)
		case p == "/":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<html><body><h1>It works!</h1><p><a href=\"/archive/\">archive</a> · <a href=\"/wp-login.php\">admin</a></p></body></html>\n")
		default:
			// what bots look for and no bait here offers: counted in the weekly report, by who answered
			mp := r.URL.Path
			if len(mp) > 120 {
				mp = mp[:120]
			}
			note := func(by string) { L.put("miss", ip, by, mp) }
			switch {
			case fixedAnswer(on, w, r):
				note("fixed")
			case comp.miss(w, r, ip, note):
			default:
				note("path") // nothing answers it
				notFound(w, r)
			}
		}
	})
}

func cutHost(h string) string {
	if len(h) > 80 {
		return h[:80]
	}
	return h
}

// ---------- Elasticsearch ----------

func elastic(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	p := r.URL.Path
	if r.Method == "PRI" { // cleartext HTTP/2 preface: ES speaks HTTP/1.1 only and just drops it
		L.put("es", ip, "probe", "PRI *")
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				c.Close()
			}
		}
		return
	}
	// 7.10.2 sends no X-elastic-product header: that came with 7.14
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	if esDataRoute(w, r, ip) { // searches, scrolls, counts, documents, stats: es_docs.go
		return
	}
	switch {
	case p == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		L.put("es", ip, "probe", "GET /")
		io.WriteString(w, `{"name":"`+MachineHostname+`","cluster_name":"office-cluster","cluster_uuid":"pW3q8Hk2TSq1bV9mZx7a1A","version":{"number":"7.10.2","build_flavor":"default","lucene_version":"8.7.0"},"tagline":"You Know, for Search"}`)
	case p == "/_cluster/health" || strings.HasPrefix(p, "/_cluster/health/"):
		L.put("es", ip, "query", r.Method+" "+p)
		code, body := esHealth(r, strings.Trim(strings.TrimPrefix(p, "/_cluster/health"), "/"))
		w.WriteHeader(code)
		io.WriteString(w, body)
	case strings.HasPrefix(p, "/_cat/health"):
		L.put("es", ip, "query", r.Method+" "+p)
		esCatHealth().write(w, r)
	case strings.HasPrefix(p, "/_cat/aliases"), strings.HasPrefix(p, "/_cat/count"), strings.HasPrefix(p, "/_cat/shards"):
		L.put("es", ip, "query", r.Method+" "+p)
		list, code, body := esCat(p)
		if code != 200 {
			w.WriteHeader(code)
			io.WriteString(w, body)
			return
		}
		list.write(w, r)
	case strings.HasPrefix(p, "/_cat/nodes"):
		L.put("es", ip, "probe", "nodes")
		esList{[]string{"ip", "heap.percent", "ram.percent", "cpu", "load_1m", "load_5m", "load_15m", "node.role", "master", "name"},
			[][]string{{MachineLANIP, "21", "61", "2", "0.31", "0.28", "0.25", "cdhilmrstw", "*", MachineHostname}},
			func(i int) bool { return i >= 1 && i <= 6 }}.write(w, r)
	case strings.HasPrefix(p, "/_nodes"):
		L.put("es", ip, "probe", "nodes")
		json.NewEncoder(w).Encode(esNodes())
	case strings.HasPrefix(p, "/_cat/indices"):
		L.put("es", ip, "list", "indices")
		esCatIndices().write(w, r)
	case r.Method == http.MethodDelete:
		L.put("es", ip, "delete", p)
		io.WriteString(w, `{"acknowledged":true}`)
	case r.Method == http.MethodPut || r.Method == http.MethodPost:
		body := readBody(r)
		if reRansom.MatchString(body) || strings.Contains(strings.ToLower(p), "read") {
			L.put("es", ip, "ransom", strings.TrimSpace(body))
		} else if name := strings.Trim(p, "/"); r.Method == http.MethodPost && !strings.Contains(name, "/") && !strings.HasPrefix(name, "_") {
			// only a PUT makes an index. nmap looks for VMware with POST /sdk
			L.put("es", ip, "query", "POST "+p)
			allowed := "GET, DELETE, HEAD, PUT"
			if name == "" {
				allowed = "HEAD, GET"
			}
			said, _ := json.Marshal("Incorrect HTTP method for uri [" + p + "] and method [POST], allowed: [" + allowed + "]")
			w.Header().Set("Allow", strings.ReplaceAll(allowed, " ", ""))
			w.WriteHeader(http.StatusMethodNotAllowed)
			io.WriteString(w, `{"error":`+string(said)+`,"status":405}`)
			return
		} else {
			L.put("es", ip, "write", p)
		}
		if wrap, ok := esWriteWrap(r.Method, p); ok {
			if said, bad := esBadBody(r, body, wrap); bad {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, said)
				return
			}
		}
		io.WriteString(w, `{"_index":"read_me","_id":"1","result":"created","_shards":{"total":2,"successful":1,"failed":0}}`)
	default:
		L.put("es", ip, "query", r.Method+" "+p)
		code, body := esRead(p, r.Method)
		w.WriteHeader(code)
		io.WriteString(w, body)
	}
}

var esIndices = []string{"customers", "invoices", "payments"}

// esNow is the clock of _cat/health; esHealthWait is how long a health
// request on a missing index waits before timing out (ES default: 30s).
var (
	esNow        = time.Now
	esHealthWait = 30 * time.Second
)

// esRead answers a read the way a real 7.10.2 with these three indices does,
// so unknown paths (/favicon.ico, ...) don't give the decoy away.
func esRead(p, method string) (int, string) {
	seg := strings.Split(strings.Trim(p, "/"), "/")
	if code, body, ok := esIndexParts(seg); ok {
		return code, body
	}
	switch {
	case len(seg) == 1 && (seg[0] == "_all" || seg[0] == "*"):
		parts := make([]string, len(esIndices))
		for i, ix := range esIndices {
			parts[i] = esIndexMeta(ix)
		}
		return 200, "{" + strings.Join(parts, ",") + "}"
	case len(seg) == 1 && seg[0] == "":
		return 405, `{"error":"Incorrect HTTP method for uri [/] and method [` + method + `], allowed: [HEAD, GET]","status":405}`
	case len(seg) == 1:
		if slices.Contains(esIndices, seg[0]) {
			return 200, "{" + esIndexMeta(seg[0]) + "}"
		}
		return esIndexError(seg[0])
	}
	return 400, `{"error":"no handler found for uri [` + p + `] and method [` + method + `]"}`
}

// esHealth answers GET /_cluster/health[/<indices>]. The node is alone and
// every index has one replica, so each index has its primary active and its
// replica unassigned: yellow, 50% of shards active.
func esHealth(r *http.Request, list string) (int, string) {
	if list == "" {
		list = "_all"
	}
	names, missingName := esResolve(list)
	n, missing := len(names), missingName != ""
	body := func(status string, timedOut bool, shards int, pct string) string {
		return fmt.Sprintf(`{"cluster_name":"office-cluster","status":"%s","timed_out":%t,"number_of_nodes":1,"number_of_data_nodes":1,"active_primary_shards":%d,"active_shards":%d,"relocating_shards":0,"initializing_shards":0,"unassigned_shards":%d,"delayed_unassigned_shards":0,"number_of_pending_tasks":0,"number_of_in_flight_fetch":0,"task_max_waiting_in_queue_millis":0,"active_shards_percent_as_number":%s}`,
			status, timedOut, shards, shards, shards, pct)
	}
	if missing {
		// a missing index never becomes healthy: ES waits out the timeout
		select {
		case <-time.After(esHealthWait):
		case <-r.Context().Done():
		}
		return 408, body("red", true, 0, "100.0")
	}
	if n == 0 {
		return 200, body("green", false, 0, "100.0")
	}
	return 200, body("yellow", false, n, "50.0")
}

// esCatHealth is GET /_cat/health.
func esCatHealth() esList {
	now := esNow().UTC()
	head := []string{"epoch", "timestamp", "cluster", "status", "node.total", "node.data", "shards", "pri", "relo", "init", "unassign", "pending_tasks", "max_task_wait_time", "active_shards_percent"}
	n := strconv.Itoa(len(esIndices))
	row := []string{strconv.FormatInt(now.Unix(), 10), now.Format("15:04:05"), "office-cluster", "yellow", "1", "1", n, n, "0", "0", n, "0", "-", "50.0%"}
	return esList{head, [][]string{row}, func(i int) bool { return i >= 4 }}
}

// esCatTable lays out a _cat answer as ES does: every column padded to its
// widest cell (the header counts only on ?v), right-aligned where right(i).
func esCatTable(head []string, rows [][]string, right func(int) bool, verbose bool) string {
	all := rows
	if verbose {
		all = append([][]string{head}, rows...)
	}
	wd := make([]int, len(head))
	for _, r := range all {
		for i, c := range r {
			wd[i] = max(wd[i], len(c))
		}
	}
	var b strings.Builder
	for _, r := range all {
		for i, c := range r {
			if i > 0 {
				b.WriteByte(' ')
			}
			pad := strings.Repeat(" ", wd[i]-len(c))
			if right(i) {
				b.WriteString(pad + c)
			} else {
				b.WriteString(c + pad)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// Per-index figures, the same as /_cat/indices.
var (
	esDocs     = map[string]int{"customers": 48211, "invoices": 210430, "payments": 91233}
	esPriStore = map[string]string{"customers": "15.6mb", "invoices": "95.2mb", "payments": "30.0mb"}
)

// esResolve expands an index list (comma list, _all, *, wildcards) the way
// ES does; it returns the first concrete name that does not exist.
func esResolve(list string) ([]string, string) {
	var out []string
	seen := map[string]bool{}
	for _, name := range strings.Split(list, ",") {
		hit := false
		for _, ix := range esIndices {
			if ok, _ := path.Match(name, ix); ok || name == "_all" {
				hit = true
				if !seen[ix] {
					seen[ix] = true
					out = append(out, ix)
				}
			}
		}
		if !hit && !strings.Contains(name, "*") {
			return nil, name
		}
	}
	slices.SortFunc(out, func(a, b string) int { return slices.Index(esIndices, a) - slices.Index(esIndices, b) })
	return out, ""
}

// esIndexParts answers the alias, mapping and settings reads: /_alias,
// /_aliases, /_mapping(s), /_settings, with or without an index list in front.
func esIndexParts(seg []string) (int, string, bool) {
	kind := map[string]string{"_alias": "aliases", "_aliases": "aliases", "_mapping": "mappings", "_mappings": "mappings", "_settings": "settings"}
	list, key := "_all", ""
	switch {
	case len(seg) == 1 && kind[seg[0]] != "":
		key = kind[seg[0]]
	case len(seg) == 2 && seg[0] == "_alias":
		// no index has an alias
		return 404, `{"error":"alias [` + seg[1] + `] missing","status":404}`, true
	case len(seg) == 2 && kind[seg[1]] != "":
		list, key = seg[0], kind[seg[1]]
	default:
		return 0, "", false
	}
	names, missing := esResolve(list)
	if missing != "" {
		code, body := esIndexError(missing)
		return code, body, true
	}
	parts := make([]string, len(names))
	for i, ix := range names {
		v := "{}"
		switch key {
		case "mappings":
			v = esMappingOf(ix)
		case "settings":
			v = esSettings(ix)
		}
		parts[i] = `"` + ix + `":{"` + key + `":` + v + `}`
	}
	return 200, "{" + strings.Join(parts, ",") + "}", true
}

// esCat answers /_cat/aliases, /_cat/count[/<indices>] and /_cat/shards.
func esCat(p string) (esList, int, string) {
	rest := strings.Trim(p, "/")
	name, list, _ := strings.Cut(strings.TrimPrefix(rest, "_cat/"), "/")
	if list == "" {
		list = "_all"
	}
	names, missing := esResolve(list)
	if missing != "" {
		code, body := esIndexError(missing)
		return esList{}, code, body
	}
	switch name {
	case "aliases":
		return esList{[]string{"alias", "index", "filter", "routing.index", "routing.search", "is_write_index"}, nil, func(int) bool { return false }}, 200, ""
	case "count":
		n := 0
		for _, ix := range names {
			n += esDocs[ix]
		}
		now := esNow().UTC()
		return esList{[]string{"epoch", "timestamp", "count"},
			[][]string{{strconv.FormatInt(now.Unix(), 10), now.Format("15:04:05"), strconv.Itoa(n)}}, func(int) bool { return false }}, 200, ""
	case "shards":
		var rows [][]string
		for _, ix := range names {
			rows = append(rows, []string{ix, "0", "p", "STARTED", strconv.Itoa(esDocs[ix]), esPriStore[ix], MachineLANIP, MachineHostname},
				[]string{ix, "0", "r", "UNASSIGNED", "", "", "", ""})
		}
		return esList{[]string{"index", "shard", "prirep", "state", "docs", "store", "ip", "node"}, rows,
			func(i int) bool { return i == 1 || i == 4 || i == 5 }}, 200, ""
	}
	return esList{}, 400, `{"error":"no handler found for uri [` + p + `] and method [GET]"}`
}

func esMappingOf(ix string) string {
	if ix == esConfig {
		return esConfigMapping
	}
	return esMapping
}

// esMapping is the mapping the three data indices share.
const esMapping = `{"properties":{"created_at":{"type":"date"},"company_name":{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":256}}},"email":{"type":"keyword"},"amount":{"type":"double"}}}`

// esSettings is the "settings" object of one decoy index.
func esSettings(ix string) string {
	return `{"index":{"creation_date":"1611590400000","number_of_shards":"1","number_of_replicas":"1","uuid":"` + baitChars("es-"+ix, alnum, 22) + `","version":{"created":"7100299"},"provided_name":"` + ix + `"}}`
}

func esIndexMeta(ix string) string {
	return `"` + ix + `":{"aliases":{},"mappings":` + esMappingOf(ix) + `,"settings":` + esSettings(ix) + `}`
}

// esIndexError is ES's error for a name that is no index (or no valid index name).
func esIndexError(name string) (int, string) {
	kind, reason, code, extra := "index_not_found_exception", "no such index ["+name+"]", 404, `"resource.type":"index_or_alias","resource.id":"`+name+`",`
	switch {
	case strings.ContainsAny(name[:1], "_-+"):
		kind, reason, code, extra = "invalid_index_name_exception", "Invalid index name ["+name+"], must not start with '_', '-', or '+'", 400, ""
	case strings.ToLower(name) != name:
		kind, reason, code, extra = "invalid_index_name_exception", "Invalid index name ["+name+"], must be lowercase", 400, ""
	}
	e := `{"type":"` + kind + `","reason":"` + reason + `",` + extra + `"index_uuid":"_na_","index":"` + name + `"}`
	return code, `{"error":{"root_cause":[` + e + `],` + e[1:len(e)-1] + `},"status":` + strconv.Itoa(code) + `}`
}

// esNodes is the one-node /_nodes answer, read from the machine profile.
func esNodes() map[string]any {
	node := map[string]any{
		"name": MachineHostname, "host": MachineHostname, "ip": MachineLANIP,
		"transport_address": MachineLANIP + ":9300", "version": "7.10.2", "build_flavor": "default",
		"roles": []string{"data", "ingest", "master", "ml", "remote_cluster_client", "transform"},
		"os": map[string]any{"name": "Linux", "pretty_name": MachineOS, "arch": "amd64", "version": MachineKernel,
			"available_processors": MachineNCPU, "allocated_processors": MachineNCPU,
			"mem": map[string]any{"total_in_bytes": int64(MachineMemKB) * 1024}},
		"jvm": map[string]any{"version": "15.0.1", "vm_name": "OpenJDK 64-Bit Server VM",
			"mem": map[string]any{"heap_max_in_bytes": int64(31) << 30}},
	}
	return map[string]any{"_nodes": map[string]int{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "office-cluster", "nodes": map[string]any{"Qh3vX8sLTzK1fN0aYw2bDg": node}}
}

// ---------- Ethereum JSON-RPC ----------

const wallet = "0x7a3f9c2b5e8d1046f2a9b7c3e5d8f0a1b2c3d4e5"

func ethereum(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	body := strings.TrimSpace(readBody(r))
	w.Header().Set("Content-Type", "application/json")
	var reqs []map[string]any
	if strings.HasPrefix(body, "[") {
		json.Unmarshal([]byte(body), &reqs)
	} else {
		var one map[string]any
		if json.Unmarshal([]byte(body), &one) == nil {
			reqs = []map[string]any{one}
		}
	}
	if len(reqs) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`)
		return
	}
	var out []map[string]any
	for _, q := range reqs {
		m, _ := q["method"].(string)
		var res any = nil
		switch m {
		case "web3_clientVersion":
			res = "Geth/v1.13.14-stable/linux-amd64/go1.21.7"
		case "net_version", "eth_chainId":
			res = map[bool]any{true: "1", false: "0x1"}[m == "net_version"]
		case "eth_blockNumber":
			res = "0x12a4f3c"
		case "eth_accounts", "personal_listAccounts":
			res = []string{wallet}
		case "eth_getBalance":
			res = "0x56bc75e2d63100000" // 100 ETH
		case "eth_gasPrice":
			res = "0x4a817c800"
		case "personal_unlockAccount":
			L.put("eth", ip, "unlock", fmt.Sprint(q["params"]))
			res = true
		case "eth_sendTransaction", "eth_signTransaction", "personal_sendTransaction", "eth_sendRawTransaction":
			to := ""
			if ps, ok := q["params"].([]any); ok && len(ps) > 0 {
				if tx, ok := ps[0].(map[string]any); ok {
					to, _ = tx["to"].(string)
				} else if s, ok := ps[0].(string); ok && m == "eth_sendRawTransaction" {
					to = "raw:" + s[:min(len(s), 24)]
				}
			}
			L.put("eth", ip, "heist", to)
			res = "0x" + strings.Repeat("3f9a", 16)
		default:
			L.put("eth", ip, "rpc", m)
			res = nil
		}
		out = append(out, map[string]any{"jsonrpc": "2.0", "id": q["id"], "result": res})
	}
	if len(out) == 1 && !strings.HasPrefix(body, "[") {
		json.NewEncoder(w).Encode(out[0])
		return
	}
	json.NewEncoder(w).Encode(out)
}

// ---------- Redis ----------

func serveRedis(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("redis: %v", err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go redisConn(c)
	}
}

func readRESP(br *bufio.Reader) ([]string, error) {
	line, err := readLine(br)
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") { // inline command
		return strings.Fields(line), nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 || n > 64 {
		return nil, fmt.Errorf("bad array")
	}
	args, total := make([]string, 0, n), 0
	for i := 0; i < n; i++ {
		h, err := readLine(br)
		if err != nil {
			return nil, err
		}
		h = strings.TrimRight(h, "\r\n")
		if !strings.HasPrefix(h, "$") {
			return nil, fmt.Errorf("bad bulk")
		}
		size, err := strconv.Atoi(h[1:])
		if err != nil || size < 0 || size > 64<<10 {
			return nil, fmt.Errorf("bad size")
		}
		if total += size; total > maxRedis {
			return nil, fmt.Errorf("request too big")
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

// redisKnown are real Redis 6.2 commands: those without their own case still answer +OK, as before.
// Any other name gets the error a real Redis sends, since "+OK" to a made-up command is a honeypot tell.
var redisKnown = map[string]bool{}

// redisWrite are the commands that change the dataset: on an open Redis every
// one of them is an abuse attempt, so the brain bans whoever sends them.
var redisWrite = map[string]bool{}

func init() {
	for _, c := range strings.Fields(`SET SETEX SETNX PSETEX MSET MSETNX GETSET GETDEL APPEND SETRANGE INCR INCRBY
		INCRBYFLOAT DECR DECRBY LPUSH LPUSHX RPUSH RPUSHX LPOP RPOP LSET LREM LINSERT LMOVE RPOPLPUSH SADD SREM SPOP
		SMOVE SINTERSTORE SUNIONSTORE SDIFFSTORE HSET HSETNX HMSET HDEL HINCRBY HINCRBYFLOAT ZADD ZINCRBY ZREM
		ZPOPMIN ZPOPMAX ZRANGESTORE ZINTERSTORE ZUNIONSTORE ZDIFFSTORE SETBIT BITFIELD BITOP PFADD PFMERGE
		GEOADD EXPIRE EXPIREAT PEXPIRE PEXPIREAT PERSIST RENAME RENAMENX MOVE COPY SWAPDB RESTORE MIGRATE
		EVAL EVALSHA SCRIPT DEBUG FUNCTION FCALL SORT SHUTDOWN SAVE BGSAVE`) {
		redisWrite[c] = true
	}
}

func init() {
	for _, c := range strings.Fields(`APPEND BGREWRITEAOF BGSAVE BITCOUNT BLPOP BRPOP CLIENT CLUSTER COMMAND CONFIG DBSIZE DEBUG DECR DECRBY DEL DISCARD
		DUMP ECHO EVAL EVALSHA EXEC EXISTS EXPIRE EXPIREAT FLUSHALL FLUSHDB GET GETDEL GETEX GETRANGE GETSET HDEL HELLO HEXISTS HGET
		HGETALL HINCRBY HKEYS HLEN HMGET HMSET HSET HSETNX HVALS INCR INCRBY INFO KEYS LASTSAVE LINDEX LLEN LPOP LPUSH LRANGE LREM
		LSET LTRIM MEMORY MGET MIGRATE MODULE MONITOR MOVE MSET MULTI OBJECT PERSIST PEXPIRE PING PSUBSCRIBE PTTL PUBLISH QUIT
		RANDOMKEY READONLY RENAME RENAMENX REPLICAOF RESET RESTORE ROLE RPOP RPUSH SADD SAVE SCAN SCARD SCRIPT SDIFF SELECT SET SETEX
		SETNX SHUTDOWN SINTER SISMEMBER SLAVEOF SLOWLOG SMEMBERS SPOP SREM STRLEN SUBSCRIBE SWAPDB SYNC PSYNC TIME TOUCH TTL TYPE
		UNLINK UNSUBSCRIBE WAIT WATCH XADD XLEN XRANGE ZADD ZCARD ZRANGE ZREM ZSCORE ACL AUTH LATENCY LOLWUT`) {
		redisKnown[c] = true
	}
}

// redisUnknown is Redis 6.2's reply to an unknown command name (server.c, processCommand).
func redisUnknown(args []string) string {
	rest := ""
	for _, a := range args[1:] {
		if len(rest) >= 128 {
			break
		}
		if room := 128 - len(rest); len(a) > room {
			a = a[:room]
		}
		rest += "`" + a + "`, "
	}
	name := args[0]
	if len(name) > 128 {
		name = name[:128]
	}
	msg := strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf("unknown command `%s`, with args beginning with: %s", name, rest))
	return "-ERR " + msg + "\r\n"
}

var (
	reProtoLine = regexp.MustCompile(`^(HTTP|RTSP|SIP)/\d`)
	reHeader    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*:`)
)

// redisProbe names the protocol an inline line speaks when it is not Redis: a
// scanner fingerprinting the port (nmap -sV) sends HTTP, RTSP, SIP, TLS, RDP…
// to every service. "" is a line that could be a command, known or not.
func redisProbe(args []string) string {
	cmd := strings.ToUpper(args[0])
	if len(args) == 3 && (cmd == "GET" || !redisKnown[cmd] && !redisWrite[cmd]) {
		if m := reProtoLine.FindStringSubmatch(args[2]); m != nil {
			return m[1] + ": " + strings.Join(args, " ")
		}
	}
	if redisKnown[cmd] || redisWrite[cmd] {
		return ""
	}
	line := strings.Join(args, " ")
	switch {
	case strings.Contains(line, "mstshash="):
		return "RDP"
	case !utf8.ValidString(line) || strings.ContainsFunc(line, unicode.IsControl):
		return "binary"
	case strings.HasPrefix(line, "<"):
		return "XML"
	case reHeader.MatchString(args[0]):
		return "header: " + line
	case cmd == "HELP" && len(args) == 1:
		return "HELP"
	}
	return ""
}

func bulk(s string) string { return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s) }

func redisConn(c net.Conn) {
	defer c.Close()
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	br := bufio.NewReaderSize(c, 4096)
	c.SetDeadline(time.Now().Add(5 * time.Minute))
	ip = proxySource(br, ip) // the fake shell's redis-cli names its attacker
	box := redisMem.open(ip) // redis_state.go
	pass := ""               // a requirepass lasts one connection: nobody is asked for it afterwards
	L.put("redis", ip, "connect", "")
	probed := false // one probe event per connection; the rest of its text is not commands
	for i := 0; i < 300; i++ {
		c.SetDeadline(time.Now().Add(5 * time.Minute))
		first, _ := br.Peek(1)
		inline := len(first) == 1 && first[0] != '*'
		args, err := readRESP(br)
		if err != nil {
			if err == errLongLine { // word for word what Redis says before it hangs up
				io.WriteString(c, "-ERR Protocol error: too big inline request\r\n")
			}
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		line := strings.Join(args, " ")
		reply := "+OK\r\n"
		if inline && !probed {
			if kind := redisProbe(args); kind != "" {
				probed = true
				L.put("redis", ip, "probe", kind)
			}
		}
		redisMem.Lock()
		switch cmd {
		case "PING":
			reply = "+PONG\r\n"
		case "INFO":
			info := "# Server\r\nredis_version:6.2.6\r\nos:Linux " + MachineKernel + " x86_64\r\n# Keyspace\r\n"
			if n := len(box.keys); n > 0 {
				info += fmt.Sprintf("db0:keys=%d,expires=0\r\n", n)
			}
			reply = fmt.Sprintf("$%d\r\n%s\r\n", len(info), info)
		case "KEYS":
			reply = fmt.Sprintf("*%d\r\n", len(box.keys))
			for k := range box.keys {
				reply += fmt.Sprintf("$%d\r\n%s\r\n", len(k), k)
			}
		case "GET":
			v, ok := "", false
			if len(args) > 1 {
				v, ok = box.keys[args[1]]
			}
			reply = "$-1\r\n"
			if ok {
				reply = fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
			}
		case "SET":
			if len(args) > 2 {
				redisMem.set(box, args[1], args[2])
				if rePlanted.MatchString(args[2]) { // first: its text can look like a note's
					L.put("redis", ip, "payload", args[2])
				} else if reRansom.MatchString(args[2]) {
					L.put("redis", ip, "ransom", args[2])
				} else if strings.Contains(args[2], "* * *") || strings.Contains(args[2], "ssh-rsa") {
					L.put("redis", ip, "payload", args[2])
				} else {
					L.put("redis", ip, "set", strings.Join(args[1:], " "))
				}
			}
		case "CONFIG":
			switch {
			case len(args) > 2 && strings.EqualFold(args[1], "SET"):
				L.put("redis", ip, "config", strings.Join(args[2:], " "))
				if len(args) > 3 {
					if k := strings.ToLower(args[2]); k == "requirepass" {
						pass = args[3]
					} else if _, ok := box.conf[k]; ok && len(args[3]) <= 1024 {
						box.conf[k] = args[3]
					}
				}
			case len(args) > 2 && strings.EqualFold(args[1], "GET"):
				var parts []string
				for _, k := range []string{"dir", "dbfilename", "requirepass", "protected-mode", "bind", "port", "save", "appendonly", "maxmemory", "daemonize"} {
					if ok, _ := path.Match(strings.ToLower(args[2]), k); ok {
						v := box.conf[k]
						if k == "requirepass" {
							v = pass
						}
						parts = append(parts, bulk(k), bulk(v))
					}
				}
				reply = fmt.Sprintf("*%d\r\n%s", len(parts), strings.Join(parts, ""))
			}
		case "AUTH":
			switch {
			case len(args) == 2:
				reply = "-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?\r\n"
			case len(args) == 3 && args[1] == "default":
			case len(args) == 3:
				reply = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
			default:
				reply = "-ERR wrong number of arguments for 'auth' command\r\n"
			}
			L.put("redis", ip, "cmd", line)
		case "DBSIZE":
			reply = fmt.Sprintf(":%d\r\n", len(box.keys))
		case "ECHO":
			if len(args) == 2 {
				reply = bulk(args[1])
			}
		case "EXISTS", "DEL", "UNLINK":
			if cmd != "EXISTS" {
				L.put("redis", ip, "del", line)
			}
			n := 0
			for _, k := range args[1:] {
				if _, ok := box.keys[k]; ok {
					n++
					if cmd != "EXISTS" {
						delete(box.keys, k)
					}
				}
			}
			reply = fmt.Sprintf(":%d\r\n", n)
		case "TYPE":
			reply = "+none\r\n"
			if len(args) > 1 {
				if _, ok := box.keys[args[1]]; ok {
					reply = "+string\r\n"
				}
			}
		case "FLUSHALL", "FLUSHDB":
			L.put("redis", ip, "flush", cmd)
			clear(box.keys)
		case "SLAVEOF", "REPLICAOF", "MODULE":
			L.put("redis", ip, "module", line)
		case "SAVE", "BGSAVE", "SELECT", "CLIENT", "QUIT":
			if cmd == "SAVE" || cmd == "BGSAVE" {
				L.put("redis", ip, "write", line)
			}
		default:
			if redisWrite[cmd] {
				L.put("redis", ip, "write", line)
			} else if redisKnown[cmd] || !inline || !probed {
				L.put("redis", ip, "cmd", line)
			}
			if !redisKnown[cmd] {
				reply = redisUnknown(args)
			}
		}
		box.at = redisNow()
		redisMem.Unlock()
		if _, err := c.Write([]byte(reply)); err != nil || cmd == "QUIT" {
			return
		}
	}
}
