package main

// The weekly trap report: what worked, where bots gave up, what they looked for
// and found nothing. Plain Markdown, rendered from a Week and the one before it.

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const seenMax = 20000

// Seen maps a hash of everything already reported (commands, paths, hosts, images)
// to the week number (y*53+w) it was first seen, so the report can mark what is new.
type Seen map[string]int

func seenKey(kind, v string) string {
	h := fnv.New64a()
	h.Write([]byte(kind + ":" + v))
	return fmt.Sprintf("%016x", h.Sum64())
}

func (s Seen) isNew(kind, v string) bool { _, ok := s[seenKey(kind, v)]; return !ok }

// seenKinds lists what the report tracks for novelty, and where each lives in a Week.
func seenKinds(w *Week) map[string]map[string]int {
	return map[string]map[string]int{"cmd": w.Cmds, "path": w.Misses, "host": w.Samples["host"], "image": w.Samples["image"], "sshkey": keyCounts(w)}
}

// absorb adds the week's items; past seenMax the oldest weeks are dropped first.
func (s Seen) absorb(w *Week, n int) {
	for kind, m := range seenKinds(w) {
		for v := range m {
			if k := seenKey(kind, v); s[k] == 0 {
				s[k] = n
			}
		}
	}
	if len(s) <= seenMax {
		return
	}
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if s[keys[i]] != s[keys[j]] {
			return s[keys[i]] < s[keys[j]]
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys[:len(s)-seenMax] {
		delete(s, k)
	}
}

type reportMeta struct {
	Node, Version string
	From, To      time.Time
	Providers     []ProviderRow // the week's attackers grouped by network owner
	NoLookup      int           // addresses no RDAP lookup covered yet
	CountryGaps   []CountryGap  // GeoIP country differs from the registry's
}

// CountryGap counts the week's addresses GeoIP places in Geo whose network
// is registered (RDAP) in Reg.
type CountryGap struct {
	Geo, Reg string
	IPs      int
}

// mdCell makes attacker text inert for one Markdown table cell: one line, pipes
// escaped, and inside a code span, so no viewer renders it as HTML or links and any
// reader (person or model) sees it as quoted data.
func mdCell(s string) string {
	s = strings.NewReplacer("|", `\|`, "\r\n", " ", "\n", " ", "\r", " ", "\t", " ", "`", "'").Replace(s)
	if s = strings.TrimSpace(cutChars(s, maxItemChars)); s == "" {
		return ""
	}
	return "`" + s + "`"
}

func delta(cur, prev float64, hasPrev bool) string {
	if !hasPrev || prev == 0 {
		return "—"
	}
	return fmt.Sprintf("%+.0f%%", (cur-prev)/prev*100)
}

func (w *Week) decoyHits() int {
	n := 0
	for _, tw := range w.Traps {
		n += tw.Hits
	}
	return n
}

func newMark(seen Seen, kind, v string) string {
	if seen.isNew(kind, v) {
		return " **new**"
	}
	return ""
}

func renderReport(cur, prev *Week, seen Seen, fams []*Family, m reportMeta) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	hasPrev := prev != nil
	if prev == nil {
		prev = newWeek(m.From.AddDate(0, 0, -7))
	}

	p("# ATLAS//ICE weekly report — %s", cur.ID)
	p("")
	p("%s · %s · %s – %s", mdCell(m.Node), mdCell(m.Version), m.From.Format("2006-01-02"), m.To.Format("2006-01-02"))

	p("\n## Summary\n")
	p("| Metric | This week | Previous | Change |")
	p("|---|---:|---:|---:|")
	row := func(name string, c, pv float64, show func(float64) string) {
		prevCell := "—"
		if hasPrev {
			prevCell = show(pv)
		}
		p("| %s | %s | %s | %s |", name, show(c), prevCell, delta(c, pv, hasPrev))
	}
	num := func(x float64) string { return fmt.Sprintf("%.0f", x) }
	row("Tarpit connections", float64(cur.Conns), float64(prev.Conns), num)
	row("Unique IPs", float64(len(cur.IPs)), float64(len(prev.IPs)), num)
	row("Time wasted", cur.Seconds, prev.Seconds, fmtDur)
	row("Bans", float64(cur.Bans), float64(prev.Bans), num)
	row("Sent to AbuseIPDB", float64(cur.Reports), float64(prev.Reports), num)
	row("Shell sessions", float64(cur.Sessions), float64(prev.Sessions), num)
	row("Decoy hits", float64(cur.decoyHits()), float64(prev.decoyHits()), num)
	if !hasPrev {
		p("\nThis is the first week with statistics: there is no previous week to compare.")
	}

	p("\n## Decoys\n")
	ids := make([]string, 0, len(cur.Traps))
	for id := range cur.Traps {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, c := cur.Traps[ids[i]].Hits, cur.Traps[ids[j]].Hits
		if a != c {
			return a > c
		}
		return ids[i] < ids[j]
	})
	p("| Decoy | Hits | IPs | Depth | Bans | Time held | Change |")
	p("|---|---:|---:|---:|---:|---:|---:|")
	for _, id := range ids {
		tw := cur.Traps[id]
		depth := 0.0
		if len(tw.IPs) > 0 {
			depth = float64(tw.Hits) / float64(len(tw.IPs))
		}
		pv := 0.0
		if pt := prev.Traps[id]; pt != nil {
			pv = float64(pt.Hits)
		}
		p("| %s | %d | %d | %.1f | %d | %s | %s |", mdCell(id), tw.Hits, len(tw.IPs), depth, tw.Bans, held(tw.Seconds), delta(float64(tw.Hits), pv, hasPrev))
	}
	var silent []string
	for id, pt := range prev.Traps {
		if pt.Hits > 0 && (cur.Traps[id] == nil || cur.Traps[id].Hits == 0) {
			silent = append(silent, id)
		}
	}
	sort.Strings(silent)
	if len(silent) > 0 {
		p("\nSilent this week: %s", mdCell(strings.Join(silent, ", ")))
	}

	p("\n## What they were after\n")
	p("Attackers whose fake shell commands show each goal (one attacker can have several).\n")
	p("| Goal | Attackers |")
	p("|---|---:|")
	any := false
	for _, d := range intents {
		if n := len(cur.IntentIPs[d.ID]); n > 0 {
			p("| %s | %d |", d.Label, n)
			any = true
		}
	}
	if !any {
		p("| none | 0 |")
	}

	p("\n## AI shell\n")
	cmds := make([]float64, len(cur.SessionCmds))
	for i, n := range cur.SessionCmds {
		cmds[i] = float64(n)
	}
	p("%d sessions\n", cur.Sessions)
	p("- Session length: median %s · p95 %s · max %s", fmtSecs(percentile(cur.SessionSecs, 50)), fmtSecs(percentile(cur.SessionSecs, 95)), fmtSecs(percentile(cur.SessionSecs, 100)))
	p("- Commands per session: median %.0f · p95 %.0f · max %.0f", percentile(cmds, 50), percentile(cmds, 95), percentile(cmds, 100))
	p("\nLast command before leaving:\n")
	p("| Command | Sessions |")
	p("|---|---:|")
	for _, x := range top(cur.LastCmds, 15) {
		p("| %s | %d |", mdCell(x.K), x.N)
	}
	p("\nMost used commands:\n")
	p("| Command | Times |")
	p("|---|---:|")
	for _, x := range top(cur.Cmds, 20) {
		p("| %s%s | %d |", mdCell(x.K), newMark(seen, "cmd", x.K), x.N)
	}

	p("\n## Credentials tried\n")
	p("%d login attempts · %s usernames · %s passwords · %s pairs", cur.LoginTries, orMore(len(cur.Users), capLogins), orMore(len(cur.Passwords), capLogins), orMore(len(cur.Logins), capLogins))
	for _, k := range []struct {
		title, col string
		m          map[string]int
	}{{"Pairs", "Username / password", cur.Logins}, {"Usernames", "Username", cur.Users}, {"Passwords", "Password", cur.Passwords}} {
		if len(k.m) == 0 {
			continue
		}
		p("\n%s:\n", k.title)
		p("| %s | Tries |", k.col)
		p("|---|---:|")
		for _, x := range top(k.m, 15) {
			p("| %s | %d |", mdCell(x.K), x.N)
		}
	}

	p("\n## Looked for, not found\n")
	p("Paths asked of the decoys that no decoy answers.\n")
	p("| Path | Requests |")
	p("|---|---:|")
	for _, x := range top(cur.Misses, 30) {
		p("| %s%s | %d |", mdCell(x.K), newMark(seen, "path", x.K), x.N)
	}

	for _, k := range []struct {
		title, say string
		m          map[string]int
	}{{"Answered by the AI", "Paths with no decoy of their own, where the AI wrote the page.", cur.AIPages},
		{"Answered all the same", "Paths with no bait, answered by a fixed page or the tarpit.", cur.Answered}} {
		if len(k.m) == 0 {
			continue
		}
		p("\n## %s\n", k.title)
		p("%s\n", k.say)
		p("| Path | Requests |")
		p("|---|---:|")
		for _, x := range top(k.m, 30) {
			p("| %s | %d |", mdCell(x.K), x.N)
		}
	}

	p("\n## Payloads and downloads\n")
	for _, k := range []struct{ kind, title string }{{"host", "Download hosts"}, {"image", "Docker images"}, {"redis", "Redis payloads"}, {"dlalias", "Renamed downloaders (curl or wget under another name)"}, {"prompt", "Prompts on the free GPU"}, {"pulsar", "Pulsar writes"}, {"weblogic", "WebLogic exploit paths"}, {"btc", "Bitcoin drain attempts"}, {"first", "First bytes sent to ADB, POP3 and IMAP"}, {"galah", "Galah requests"}, {"gopot", "go-pot tarpit hits"}} {
		list := top(cur.Samples[k.kind], 15)
		if len(list) == 0 {
			continue
		}
		p("%s:\n", k.title)
		p("| Item | Times |")
		p("|---|---:|")
		for _, x := range list {
			mark := ""
			if k.kind == "host" || k.kind == "image" {
				mark = newMark(seen, k.kind, x.K)
			}
			p("| %s%s | %d |", mdCell(x.K), mark, x.N)
		}
		p("")
	}

	p("\n## Planted SSH keys\n")
	if fps := topKeys(cur, 20); len(fps) == 0 {
		p("No keys planted.")
	} else {
		p("Keys written into authorized_keys (fake shell or Redis), by the fingerprint `ssh-keygen -lf` prints. The comment is the attacker's own label.\n")
		p("| Fingerprint | Type | Comment | Times | IPs | First seen | Last seen |")
		p("|---|---|---|---:|---:|---|---|")
		for _, fp := range fps {
			k := cur.Keys[fp]
			p("| `%s`%s | %s | %s | %d | %d | %s | %s |", fp, newMark(seen, "sshkey", fp), mdCell(k.Algo), mdCell(k.Comment), k.Times, len(k.IPs),
				k.First.UTC().Format("2006-01-02 15:04"), k.Last.UTC().Format("2006-01-02 15:04"))
		}
	}

	p("\n## AI infrastructure discovery\n")
	if len(cur.AIProbes) == 0 {
		p("No requests for MCP servers or LLM APIs.")
	} else {
		total := 0
		for _, n := range cur.AIProbes {
			total += n
		}
		p("%d requests from %d addresses looking for MCP servers and LLM APIs (/mcp, /sse, /v1/models, Ollama's /api…), answered by a decoy or not.\n", total, len(cur.AIProbeIPs))
		p("| Request | Times |")
		p("|---|---:|")
		for _, x := range top(cur.AIProbes, 20) {
			p("| %s | %d |", mdCell(x.K), x.N)
		}
	}

	p("\n## AI attackers\n")
	p("| Signal | This week | Previous |")
	p("|---|---:|---:|")
	for _, k := range []struct{ key, label string }{{"checkin", "Agent check-ins"}, {"burner", "Token burner steps"}, {"gatewaykey", "Bait AI key used"}, {"prompt", "Prompts on the free GPU"}, {"aiop", "AI at the keyboard"}, {"human", "Humans at the keyboard"}} {
		p("| %s | %d | %d |", k.label, cur.AI[k.key], prev.AI[k.key])
	}

	p("\n## Families\n")
	from, to := m.From.UTC().Format(time.RFC3339), m.To.UTC().Format(time.RFC3339)
	var fresh, back []*Family
	var biggest *Family
	for _, f := range fams {
		switch {
		case f.First >= from && f.First < to:
			fresh = append(fresh, f)
		case f.First < from && f.Last >= from:
			back = append(back, f)
		default:
			continue
		}
		if biggest == nil || f.Size > biggest.Size {
			biggest = f
		}
	}
	famLine := func(label string, fs []*Family) {
		names := make([]string, len(fs))
		for i, f := range fs {
			names[i] = fmt.Sprintf("%s (%d)", f.Name, f.Size)
		}
		if len(names) == 0 {
			names = []string{"none"}
		}
		p("- %s: %s", label, mdCell(strings.Join(names, ", ")))
	}
	famLine("New", fresh)
	famLine("Back", back)
	if biggest != nil {
		p("- Biggest: %s, %d members, %d countries", mdCell(biggest.Name), biggest.Size, biggest.Countries)
	}

	p("\n## New this week\n")
	n := 0
	for _, kind := range []string{"cmd", "path", "host", "image", "sshkey"} {
		for _, x := range top(seenKinds(cur)[kind], 1<<30) {
			if seen.isNew(kind, x.K) && n < 100 {
				p("- %s: %s (%d)", kind, mdCell(x.K), x.N)
				n++
			}
		}
	}
	if n == 0 {
		p("Nothing new.")
	}

	p("\n## GeoIP country vs registry country\n")
	if len(m.CountryGaps) == 0 {
		p("No differences among the addresses looked up.")
	} else {
		p("GeoIP says where an address seems to be; the registry (RDAP) says where its network is registered. Addresses where the two differ:\n")
		p("| GeoIP | Registered in | IPs |")
		p("|---|---|---:|")
		for i, g := range m.CountryGaps {
			if i == 20 {
				p("\n%d more pairs not shown.", len(m.CountryGaps)-20)
				break
			}
			p("| %s | %s | %d |", mdCell(g.Geo), mdCell(g.Reg), g.IPs)
		}
	}

	p("\n## Abuse contacts by provider\n")
	if len(m.Providers) == 0 {
		p("No network lookups yet.")
	} else {
		p("One report per provider covers all its addresses (the dossier's *Prepare report to provider* writes it).\n")
		p("| Provider | Country | Type | IPs | Abuse email |")
		p("|---|---|---|---:|---|")
		for i, r := range m.Providers {
			if i == 30 {
				p("\n%d more providers not shown.", len(m.Providers)-30)
				break
			}
			p("| %s | %s | %s | %d | %s |", mdCell(r.Org), mdCell(r.Country), mdCell(r.Kind), r.IPs, mdCell(r.Abuse))
		}
	}
	if m.NoLookup > 0 {
		p("\n%d addresses still waiting for a lookup.", m.NoLookup)
	}

	p("\n## All commands\n")
	if len(cur.Cmds) == 0 {
		p("No commands this week.")
	} else {
		p("Every command typed in the fake shell this week, most used first.\n")
		p("| Command | Times |")
		p("|---|---:|")
		for _, x := range top(cur.Cmds, 1<<30) {
			p("| %s | %d |", mdCell(x.K), x.N)
		}
		if len(cur.Cmds) >= capCmds {
			p("\nOnly the first %d different commands of the week are kept.", capCmds)
		}
	}
	return b.String()
}

// tokenOK accepts the read-only report token. It opens nothing but GET /api/weekly….
func (b *brain) tokenOK(r *http.Request) bool {
	t, ok := strings.CutPrefix(r.Header.Get("authorization"), "Bearer ")
	return ok && b.cfg.ReportToken != "" && subtle.ConstantTimeCompare([]byte(t), []byte(b.cfg.ReportToken)) == 1
}

func (b *brain) weeklyRoutes(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		withPass := auth(h)
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if b.tokenOK(r) {
				h(w, r)
				return
			}
			withPass(w, r)
		}
	}
	md := func(w http.ResponseWriter, body []byte) {
		w.Header().Set("content-type", "text/markdown; charset=utf-8")
		w.Header().Set("cache-control", "no-store")
		w.Write(body)
	}
	mux.HandleFunc("/api/weekly", read(func(w http.ResponseWriter, r *http.Request) {
		j, _ := json.Marshal(b.reportList())
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.Write(j)
	}))
	mux.HandleFunc("/api/weekly/now", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" { // as in banRoutes
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		b.mu.Lock()
		out := b.reportNow()
		b.mu.Unlock()
		md(w, []byte(out))
	}))
	mux.HandleFunc("/api/weekly/", read(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/weekly/"), ".md")
		if ok && id == "latest" {
			if list := b.reportList(); len(list) > 0 {
				id = list[0].ID
			}
		}
		if !ok || !reWeekID.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		body, err := os.ReadFile(filepath.Join(b.reportsDir(), id+".md"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		md(w, body)
	}))
}

// percentile is the nearest-rank p-th percentile of xs (xs is not changed).
func percentile(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	i := int(math.Ceil(p/100*float64(len(s)))) - 1
	return s[max(0, min(i, len(s)-1))]
}

// fmtSecs writes a session length in seconds, with minutes or hours beside
// the long ones: most bot sessions last a few seconds.
func fmtSecs(s float64) string {
	out := fmt.Sprintf("%.0f s", s)
	if s < 10 {
		out = fmt.Sprintf("%.1f s", s)
	}
	if s >= 120 {
		out += " (" + fmtDur(s) + ")"
	}
	return out
}

// held is a decoy's time-held cell: "—" for decoys that answer requests and hold
// no connection, so they measure no time.
func held(sec float64) string {
	if sec <= 0 {
		return "—"
	}
	return fmtDur(sec)
}
