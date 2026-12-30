package main

// Reads the logs of optional companion honeypots installed next to atlas-ice:
// Galah (0x4D31/galah, an LLM-powered web honeypot) and go-pot (ryanolee/go-pot,
// an HTTP/FTP tarpit that streams endless fake secrets). Both emit one JSON
// object per line; the brain tails the files only when they exist.
// Runs with brain.mu held.

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// One JSON line of Galah's event log (0x4D31/galah --event-log-file).
type galahLine struct {
	EventTime string   `json:"eventTime"`
	SrcIP     string   `json:"srcIP"`
	SrcHost   string   `json:"srcHost"`
	SrcPort   string   `json:"srcPort"`
	Port      string   `json:"port"`
	Msg       string   `json:"msg"`
	Tags      []string `json:"tags"`
	Request   struct {
		Method    string `json:"method"`
		Request   string `json:"request"`
		UserAgent string `json:"userAgent"`
		SessionID string `json:"sessionID"`
		Body      string `json:"body"`
	} `json:"httpRequest"`
	Suricata []struct {
		SID string `json:"sid"`
		Msg string `json:"msg"`
	} `json:"suricataMatches"`
}

// One JSON line of go-pot's zap logs. HTTP access lines carry method/path/qs/
// duration; FTP lines report actions on the fake filesystem (command +
// path/user/pass/...).
type gopotLine struct {
	Level    string `json:"level"`
	Msg      string `json:"msg"`
	SrcIP    string `json:"src_ip"`
	IP       string `json:"ip"`
	RemoteIP string `json:"remote_ip"`
	Type     string `json:"type"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	QS       string `json:"qs"`
	Duration string `json:"duration"`
	Phase    string `json:"phase"`
	Command  string `json:"command"`
	Args     string `json:"args"`
	User     string `json:"user"`
	Pass     string `json:"pass"`
	ClientIP string `json:"client_ip"`
	SrcAddr  string `json:"src_addr"`
	SrcHost  string `json:"src_host"`
	NewPath  string `json:"new_path"`
}

func (b *brain) onGalah(line string) {
	var e galahLine
	if json.Unmarshal([]byte(line), &e) != nil {
		return
	}
	ip := clean(e.SrcIP)
	if ip == "" || e.Msg == "" {
		return
	}
	method := strings.ToUpper(e.Request.Method)
	path, _, _ := strings.Cut(e.Request.Request, " ")
	if path == "" {
		path = "/"
	}
	if method == "" {
		method = "GET"
	}
	target := method + " " + cut(path, 120)
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.muteWeek(ip)()
	b.wk.hit("galah", ip, 0)
	b.cityKnock(ip, "galah")
	action := "request"
	if len(e.Suricata) > 0 {
		action = "exploit"
	}
	defer b.from("galah", action)()
	b.weekLure("galah/req", target)
	b.rollDay(time.Now())
	p := b.profile(ip)
	p.Galah++
	big := false
	if p.Galah == 1 {
		b.event(2, ip, "found the LLM honeypot")
	}
	if !slices.Contains(p.GalahPaths, target) {
		p.GalahPaths = addUnique(p.GalahPaths, target, 10)
		tags := ""
		if len(e.Tags) > 0 {
			tags = " [" + cut(strings.Join(e.Tags, ","), 40) + "]"
		}
		if e.Msg == "failedResponse" {
			b.event(2, ip, "got an empty reply from the LLM honeypot ("+cut(target, 50)+")"+tags)
		} else {
			b.event(2, ip, "probed the LLM honeypot: "+cut(target, 60)+tags)
		}
	}
	if body := strings.TrimSpace(e.Request.Body); body != "" {
		p.trackCmd("galah " + target + " <<< " + body)
	}
	if len(e.Suricata) > 0 {
		p.Tags["dropper"] = true
		p.Sample = addUnique(p.Sample, "suricata "+e.Suricata[0].Msg, 6)
		b.addXP("lures", 30)
		b.event(2, ip, "tripped a Suricata rule on the LLM honeypot: "+cut(e.Suricata[0].Msg, 60))
		b.lureBan("galah", ip, "Suricata rule match: "+cut(e.Suricata[0].Msg, 60))
		big = true
	}
	if method != "GET" && method != "HEAD" {
		p.Tags["squatter"] = true
		big = true
	}
	b.decoy("galah", big, p.Galah, ip, method+" "+target)
	b.reclassify(p)
	b.bestiaryDirty = true
}

// from is the address of the client, under whichever name this line has it.
func (e gopotLine) from() string {
	ip := e.SrcIP
	for _, f := range []string{e.ClientIP, e.SrcHost, e.IP, e.RemoteIP} {
		if ip == "" {
			ip = f
		}
	}
	if ip == "" && e.SrcAddr != "" {
		if h, _, err := net.SplitHostPort(e.SrcAddr); err == nil {
			ip = h
		} else {
			ip = e.SrcAddr
		}
	}
	return ip
}

func (b *brain) onGoPot(line string) {
	var e gopotLine
	if json.Unmarshal([]byte(line), &e) != nil {
		return
	}
	ip := e.from()
	if ip = clean(ip); ip == "" {
		return
	}
	ftp := e.Type == "ftp" || e.User != "" || (e.Command != "" && e.Method == "")
	http := (e.Method != "" || e.Path != "") && e.Phase != "start" // the start phase has no duration yet
	if !ftp && !http {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.muteWeek(ip)()
	b.wk.hit("gopot", ip, 0)
	b.cityKnock(ip, "gopot")
	action := "request"
	if ftp {
		action = map[string]string{"auth_user": "login", "client_connected": "connect"}[e.Command]
		if action == "" {
			action = cut(e.Command, 40)
		}
	}
	defer b.from("gopot", action)()
	b.rollDay(time.Now())
	p := b.profile(ip)
	big := false
	extra := p.GoPot
	if ftp {
		big = b.gopotFTP(ip, p, e)
	} else {
		big, extra = b.gopotHTTP(ip, p, e)
	}
	what := strings.TrimSpace(e.Method + " " + e.Path)
	if ftp {
		what = strings.TrimSpace("ftp " + e.Command + " " + e.User)
	}
	b.decoy("gopot", big, extra, ip, what)
	b.reclassify(p)
	b.bestiaryDirty = true
}

// go-pot FTP side: one log line per action on the fake filesystem. Credentials
// come from "auth_user" (go-pot accepts anything); uploads land as create_file
// followed by write_file lines.
func (b *brain) gopotFTP(ip string, p *Profile, e gopotLine) bool {
	path := strings.TrimSpace(e.Path)
	b.weekLure("gopot/ftp", e.Command+" "+path)
	now := time.Now().UTC().Format(time.RFC3339)
	switch e.Command {
	case "auth_user":
		pass := e.Pass
		if pass == "" {
			pass = "(empty)"
		}
		up := e.User + " / " + pass
		p.Logins++
		p.Passwords = addUnique(p.Passwords, cut(up, 60), 6)
		p.trackPass(up)
		b.wk.login(e.User, e.Pass)
		if e.Pass != "" {
			b.wallPassword(e.Pass)
		}
		b.addXP("lures", 2)
		b.event(2, ip, "FTP tarpit login "+cut(up, 50))
		return true
	case "client_connected":
		b.event(2, ip, "connected to the FTP tarpit")
	case "create_file", "create_directory", "create_directory_recursive":
		p.Tags["dropper"] = true
		p.Sample = addUnique(p.Sample, "ftp put "+cut(path, 80), 6)
		if f, ok := fileIOC(path); ok && !slices.Contains(p.Payloads, f) {
			p.Payloads = addUnique(p.Payloads, f, 20)
			p.beat(now, "dropped "+f)
		}
		b.addXP("lures", 20)
		b.event(2, ip, "dropped "+cut(path, 50)+" on the FTP tarpit")
		b.lureBan("gopot", ip, "uploaded a file to the FTP tarpit")
		return true
	case "remove", "remove_all", "rename", "truncate":
		p.Tags["eraser"] = true
		what := e.Command + " " + path
		if e.NewPath != "" {
			what += " -> " + e.NewPath
		}
		b.event(2, ip, "FTP tarpit: "+cut(what, 70))
		b.lureBan("gopot", ip, "FTP tarpit "+e.Command)
		return true
	case "open_file", "read_dir", "read_dir_names":
		if path != "" && !slices.Contains(p.GoPotPaths, "FTP "+path) {
			p.GoPotPaths = addUnique(p.GoPotPaths, "FTP "+path, 10)
			p.Sample = addUnique(p.Sample, "ftp get "+cut(path, 80), 6)
			b.event(2, ip, "looked for secrets in "+cut(path, 50)+" over FTP")
		}
	}
	return false
}

// go-pot HTTP access log (zap JSON, one line at the end of a request).
func (b *brain) gopotHTTP(ip string, p *Profile, e gopotLine) (bool, int) {
	method := strings.ToUpper(e.Method)
	if method == "" {
		method = "GET"
	}
	target := method + " " + cut(e.Path, 120)
	b.weekLure("gopot/http", target)
	if e.QS != "" {
		p.trackCmd("gopot " + e.Path + "?" + e.QS)
	}
	secs := 0.0
	if d, err := time.ParseDuration(e.Duration); err == nil {
		secs = d.Seconds()
	}
	p.GoPot++
	if secs > p.GoPotHeld {
		p.GoPotHeld = secs
	}
	switch {
	case !slices.Contains(p.GoPotPaths, target):
		p.GoPotPaths = addUnique(p.GoPotPaths, target, 10)
		b.event(2, ip, "asked go-pot for "+cut(e.Path, 60))
	case secs >= 60:
		b.addXP("lures", 5)
		b.event(2, ip, fmt.Sprintf("has been fed fake secrets for %s on go-pot", trimDur(e.Duration)))
	case p.GoPot%50 == 0:
		b.event(2, ip, fmt.Sprintf("keeps scraping go-pot (%d requests, longest hold %s)", p.GoPot, trimDur(strconv.FormatFloat(p.GoPotHeld, 'f', 0, 64)+"s")))
	}
	if secs >= 300 {
		p.Tags["greedy"] = true
	}
	return secs >= 60, p.GoPot
}

// "1m32.812s" → "1m32s" for the feed.
func trimDur(d string) string {
	if i := strings.IndexByte(d, '.'); i > 0 {
		return d[:i] + d[len(d)-1:]
	}
	return d
}
