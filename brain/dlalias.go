package main

import (
	"regexp"
	"sort"
	"strings"
)

// dlAlias is curl or wget under another name (cd1, wd1): copied or renamed
// so rules that watch for "curl … | sh" miss it. Deliberate evasion, and the
// name a crew picks is theirs: an IOC and a family link.
type dlAlias struct{ Name, Tool string }

var (
	// cp /usr/bin/curl /usr/bin/cd1 · mv `which wget` /tmp/.w · ln -sf $(which curl) x
	reDLRename = regexp.MustCompile("\\b(?:cp|mv|ln)\\s+(?:-[a-z]+\\s+)*(?:`which\\s+|\\$\\(which\\s+|\\S*/)?(curl|wget)[`)]?\\s+(?:\\S*/)?([\\w.-]{1,32})\\b")
	// cd1 -fsSL http://… · wd1 -q -O- http://…: an unknown name with curl's or wget's flags and a URL
	reDLUse = regexp.MustCompile("(?:^|[\\s;&|(`])([A-Za-z_.][\\w.-]{0,23})((?:\\s+-[A-Za-z-]+)+)\\s+[\"']?(?:https?|ftp)://")
)

var dlNotAlias = map[string]bool{"curl": true, "wget": true, "busybox": true, "fetch": true, "sudo": true, "nohup": true,
	"env": true, "timeout": true, "proxychains": true, "torsocks": true, "lwp-download": true, "aria2c": true, "axel": true}

// dlTool says which downloader a flag list belongs to: curl's -fsSL family or
// wget's -O-, "" when the flags prove neither.
func dlTool(flags string) string {
	curl, wget := false, false
	for _, f := range strings.Fields(flags) {
		if strings.HasPrefix(f, "--") {
			continue
		}
		if strings.Contains(f, "s") && strings.Contains(f, "L") {
			curl = true
		}
		if strings.Contains(f, "O") {
			wget = true
		}
	}
	switch {
	case curl:
		return "curl"
	case wget:
		return "wget"
	}
	return ""
}

// renamedDownloaders lists the renamed curl and wget in s, in order.
func renamedDownloaders(s string) []dlAlias {
	type hit struct {
		at int
		a  dlAlias
	}
	var hits []hit
	for _, m := range reDLRename.FindAllStringSubmatchIndex(s, -1) {
		name, tool := s[m[4]:m[5]], s[m[2]:m[3]]
		if !dlNotAlias[name] {
			hits = append(hits, hit{m[0], dlAlias{name, tool}})
		}
	}
	for _, m := range reDLUse.FindAllStringSubmatchIndex(s, -1) {
		name := s[m[2]:m[3]]
		if dlNotAlias[strings.ToLower(name)] {
			continue
		}
		if tool := dlTool(s[m[4]:m[5]]); tool != "" {
			hits = append(hits, hit{m[2], dlAlias{name, tool}})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].at < hits[j].at })
	var out []dlAlias
	seen := map[string]bool{}
	for _, h := range hits {
		if !seen[h.a.Name] {
			seen[h.a.Name] = true
			out = append(out, h.a)
		}
	}
	return out
}

func (a dlAlias) String() string { return a.Name + " (renamed " + a.Tool + ")" }
