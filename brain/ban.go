package main

// The truth about bans: manual ban/unban from the dossier through the local
// CrowdSec API, the ban status of an IP read live from CrowdSec (not from our own
// records), verification that a ban the LAPI accepted really became a decision,
// and the little request file the root helper (scripts/kick.sh) turns into
// `ss -K` to drop every socket of a banned attacker at once.

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// banStat is what the dossier and the live view show about an IP's ban.
type banStat struct {
	Active   bool   `json:"active"`
	Left     string `json:"left,omitempty"`     // time left, as CrowdSec reports it
	Scenario string `json:"scenario,omitempty"` // who asked for the ban
	Known    bool   `json:"known"`              // false: CrowdSec unreachable, state unknown
	at       time.Time
}

type csDecision struct {
	ID       int    `json:"id"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
	Until    string `json:"until"`
}

const banCacheTTL = 30 * time.Second

// banState answers from CrowdSec, cached for banCacheTTL. Errors are cached too:
// they mean "state unknown", not "not banned". Call without b.mu (it may hit LAPI).
func (b *brain) banState(ip string) *banStat {
	if st := b.banCached(ip); st != nil {
		return st
	}
	st := &banStat{at: time.Now()}
	if decs, err := b.decisionsFor(ip); err != nil {
		st.Known = false
	} else {
		st.Known = true
		for _, d := range decs {
			if d.Scope == "Ip" && d.Value == ip && d.Type == "ban" {
				st.Active = true
				st.Left = d.Duration
				if st.Left == "" {
					st.Left = d.Until
				}
				st.Scenario = d.Scenario
			}
		}
	}
	b.banMu.Lock()
	b.banCache[ip] = st
	b.banMu.Unlock()
	return st
}

// banCached is the cache read alone, for the live view. Call with b.mu held.
func (b *brain) banCached(ip string) *banStat {
	b.banMu.Lock()
	defer b.banMu.Unlock()
	if st := b.banCache[ip]; st != nil && time.Since(st.at) < banCacheTTL {
		return st
	}
	return nil
}

// liveBan is the ban status the live view shows: the CrowdSec answer when cached
// and fresh, else "banned" from our own records or nothing. Call with b.mu held.
func (b *brain) liveBan(ip string) *banStat {
	if st := b.banCached(ip); st != nil {
		return st
	}
	if b.banned[ip] || b.pushed[ip] {
		return &banStat{Active: true, Known: true}
	}
	return nil
}

// decisionsFor lists the active decisions on one address. Call without b.mu.
// GET /v1/decisions is a bouncer route: the LAPI wants the bouncer API key and
// answers 403 to the watcher's JWT (deleting a decision is the other way round).
func (b *brain) decisionsFor(ip string) ([]csDecision, error) {
	if b.cfg.CSBouncerKey == "" {
		return nil, fmt.Errorf("CrowdSec is not configured")
	}
	resp, err := b.lapi("GET", "/v1/decisions?scope=Ip&ip="+url.QueryEscape(ip), nil, map[string]string{"x-api-key": b.cfg.CSBouncerKey})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("decisions %d: %s", resp.StatusCode, msg)
	}
	var out []csDecision
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// asWatcher calls a route that wants the watcher's login. CrowdSec makes a new
// signing key at every start, so after a reload the token kept here is refused:
// log in again and try once more, or the ban that met the reload is lost.
func (b *brain) asWatcher(method, path string, body any) (*http.Response, error) {
	for again := false; ; again = true {
		t, err := b.login()
		if err != nil {
			return nil, err
		}
		resp, err := b.lapi(method, path, body, map[string]string{"authorization": "Bearer " + t})
		if err != nil || resp.StatusCode != 401 {
			return resp, err
		}
		b.mu.Lock()
		if b.token == t { // another ban may have logged in meanwhile
			b.token = ""
		}
		b.mu.Unlock()
		if again {
			return resp, nil
		}
		resp.Body.Close()
	}
}

// pushAlert posts the one-shot alert that makes CrowdSec create the decision.
func (b *brain) pushAlert(ip, reason, scenario, duration string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	alert := []map[string]any{{
		"scenario": scenario, "scenario_hash": "", "scenario_version": "1.0",
		"message":      fmt.Sprintf("ATLAS//ICE: %s banned (%s)", ip, reason),
		"events_count": 1, "start_at": now, "stop_at": now, "capacity": 0, "leakspeed": "0",
		"simulated": false, "events": []any{}, "labels": []string{},
		"source": map[string]any{"scope": "Ip", "value": ip, "ip": ip},
		"decisions": []map[string]any{{
			"duration": duration, "origin": "crowdsec", "scenario": scenario,
			"scope": "Ip", "type": "ban", "value": ip,
		}},
	}}
	resp, err := b.asWatcher("POST", "/v1/alerts", alert)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("alert %d: %s", resp.StatusCode, msg)
	}
	return nil
}

// afterBan runs once the LAPI accepted our alert: close the attacker's sessions,
// drop its sockets and check the decision really exists.
func (b *brain) afterBan(ip, trap string) {
	b.mu.Lock()
	b.requestKick(ip) // before closing: it tells open sockets from live session records
	b.closeSessionsOf(ip)
	b.mu.Unlock()
	d := b.verifyDelay
	if d == 0 {
		d = defaultVerifyDelay
	}
	go b.verifyBan(ip, trap, d)
}

// defaultVerifyDelay is how long after an accepted alert we check for the
// decision; brain.verifyDelay overrides it (tests).
const defaultVerifyDelay = 3 * time.Second

// verifyBan checks that a ban the LAPI accepted really became a decision: without
// one the firewall bouncer blocks nothing and "ban sent" would be a lie. On
// failure the IP may be banned again at the next offence.
func (b *brain) verifyBan(ip, trap string, delay time.Duration) {
	time.Sleep(delay)
	decs, err := b.decisionsFor(ip)
	n := 0
	if err == nil {
		for _, d := range decs {
			if d.Type == "ban" {
				n++
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > 0 || b.banned[ip] { // the decision exists, or the stream already saw it
		b.banMu.Lock()
		delete(b.banCache, ip)
		b.banMu.Unlock()
		return
	}
	delete(b.pushed, ip)
	if b.wk.Bans > 0 {
		b.wk.Bans--
	}
	if tw := b.wk.Traps[trap]; trap != "" && tw != nil && tw.Bans > 0 {
		tw.Bans--
	}
	if err != nil {
		log.Printf("ban check %s: %v", ip, err)
	}
	b.eventK(3, ip, "ban failed: CrowdSec accepted the alert but created no decision (check 'journalctl -u crowdsec')", "error")
}

// manualDurations are the durations the dossier offers; "" means the configured one.
var manualDurations = map[string]string{"": "", "4h": "4h", "24h": "24h", "168h": "168h", "8760h": "8760h"}

// manualBan bans an IP from the dashboard: its own scenario, so `cscli decisions
// list` tells a dashboard ban from an automatic one. Returns the error shown to
// the operator instead of failing silently.
func (b *brain) manualBan(ip, dur, reason string) error {
	ip = clean(ip)
	if ip == "" {
		return fmt.Errorf("not an IP address")
	}
	if b.isSelf(ip) {
		return fmt.Errorf("this is an address of this server: banning it would cut its own services off")
	}
	if isCloudflare(ip) {
		return fmt.Errorf("this is a Cloudflare address: banning it would block other visitors of your sites")
	}
	duration, ok := manualDurations[dur]
	if !ok {
		return fmt.Errorf("unknown duration")
	}
	if duration == "" {
		duration = b.cfg.BanDuration
	}
	if reason = cut(strings.TrimSpace(reason), 120); reason == "" {
		reason = "manual ban from the dashboard"
	}
	b.mu.Lock()
	if b.allowed(ip) {
		b.mu.Unlock()
		return fmt.Errorf("this address is in the never-ban list")
	}
	if b.brkLinked(ip, time.Now()) {
		b.mu.Unlock()
		return fmt.Errorf("this is Icebreaker, your own test: stop the run first")
	}
	if b.banned[ip] || b.pushed[ip] {
		b.mu.Unlock()
		return fmt.Errorf("this address is already banned")
	}
	if b.cfg.CSMachinePW == "" {
		b.mu.Unlock()
		return fmt.Errorf("CrowdSec is not configured")
	}
	b.pushed[ip] = true
	b.wk.Bans++
	b.mu.Unlock()
	if err := b.pushAlert(ip, reason, "atlas-ice/manual", duration); err != nil {
		b.mu.Lock()
		delete(b.pushed, ip)
		if b.wk.Bans > 0 {
			b.wk.Bans--
		}
		b.mu.Unlock()
		return err
	}
	log.Printf("manual ban sent: %s (%s, %s)", ip, reason, duration)
	b.afterBan(ip, "")
	return nil
}

// unban lifts every ban decision on an IP, the same `cscli decisions delete` does.
func (b *brain) unban(ip string) error {
	ip = clean(ip)
	if ip == "" {
		return fmt.Errorf("not an IP address")
	}
	if b.cfg.CSMachinePW == "" {
		return fmt.Errorf("CrowdSec is not configured")
	}
	decs, err := b.decisionsFor(ip)
	if err != nil {
		return err
	}
	removed := 0
	var ferr error
	for _, d := range decs {
		if d.Scope != "Ip" || d.Value != ip || d.Type != "ban" {
			continue
		}
		resp, err := b.asWatcher("DELETE", fmt.Sprintf("/v1/decisions/%d", d.ID), nil)
		if err != nil {
			ferr = err
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			ferr = fmt.Errorf("delete decision: HTTP %d", resp.StatusCode)
			continue
		}
		removed++
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.from("", "unban")()
	delete(b.banned, ip)
	delete(b.pushed, ip) // so a new offence bans it again
	b.banMu.Lock()
	delete(b.banCache, ip)
	b.banMu.Unlock()
	if removed > 0 {
		b.eventK(3, ip, "ban lifted by the operator", "unban")
		return ferr
	}
	if ferr != nil {
		return ferr
	}
	b.eventK(3, ip, "ban lifted by the operator (no active ban was found)", "unban")
	return nil
}

// ---------- sessions and sockets of a banned IP ----------

// requestKick drops {"ip": ...} where the root helper (atlas-ice-kick.path +
// scripts/kick.sh) turns it into `ss -K dst IP`, killing every socket to the host
// at once: tarpit, fake shells and TCP decoys, including connections we lost
// track of. `ss -K` is a no-op when nothing is open, so this fires on every ban.
// Call with b.mu held.
func (b *brain) requestKick(ip string) {
	if b.cfg.KickFile == "" {
		return
	}
	j, _ := json.Marshal(map[string]string{"ip": ip})
	tmp := b.cfg.KickFile + ".tmp"
	if os.WriteFile(tmp, j, 0o644) == nil {
		_ = os.Rename(tmp, b.cfg.KickFile)
	}
}

// endSession closes a live session and runs the closing bookkeeping. why: "end"
// (its own End line), "idle" (nothing typed for too long), "lost" (the TCP
// connection is gone) or "banned" (cut by a ban). Call with b.mu held.
func (b *brain) endSession(id, why string) {
	s := b.sessions[id]
	delete(b.sessions, id)
	if s == nil {
		return
	}
	b.archiveBoss(s)
	last := ""
	if len(s.cmds) > 0 {
		last = s.cmds[len(s.cmds)-1].Cmd
	}
	secs := time.Since(s.start).Seconds()
	restore := b.muteWeek(s.ip)
	b.wk.session(len(s.cmds), secs, last)
	// time wasted counts every trap that holds a bot: the tarpit and the fake shell,
	// each in its own row of the report
	b.S.Seconds += secs
	b.wk.Seconds += secs
	if s.proto != "" {
		b.wk.trap(s.proto).Seconds += secs
	}
	b.gameStolen(s.proto, secs)
	restore()
	b.send("tick", b.counters())
	if len(s.cmds) > 0 {
		b.finish(s.ip, s.client, s.start, time.Now(), s.cmds, false)
	}
	defer b.from(s.proto, "session_end")()
	switch why {
	case "idle":
		b.event(2, s.ip, fmt.Sprintf("fake shell session closed: nothing typed for %d minutes", b.cfg.SessionIdleMin))
	case "lost":
		b.event(2, s.ip, "fake shell session closed: the connection is gone")
	}
	if why != "banned" && len(s.cmds) > 0 && b.cfg.BanOnSessionEnd {
		go b.banTrap(s.ip, "fake shell session ended", s.proto)
	}
}

// closeSessionsOf ends every fake-shell session of one IP (a ban cuts it off).
// If the socket somehow lives on, the next Interaction simply opens a new one.
// Call with b.mu held.
func (b *brain) closeSessionsOf(ip string) {
	n := 0
	for id, s := range b.sessions {
		if s.ip == ip {
			b.endSession(id, "banned")
			n++
		}
	}
	if d := b.direct[ip]; d != nil && len(d.cmds) > 0 {
		b.finish(ip, d.client, d.first, d.last, d.cmds, true)
		d.cmds = nil
		n++
	}
	if n > 0 {
		b.sendLive()
	}
}

// liveIdleMark is how quiet a session goes before the live view calls it inactive.
const liveIdleMark = 5 * time.Minute

// sweepSessions closes fake-shell sessions that went quiet or whose TCP
// connection is already gone: without its "End" line a session would stay
// "inside" for hours. /proc is read once a minute at most. Call with b.mu held.
func (b *brain) sweepSessions(now time.Time) {
	if b.tcpAt.IsZero() || now.Sub(b.tcpAt) >= time.Minute {
		b.tcpAt = now
		b.tcpLive = readTCPRemotes(map[int]bool{b.cfg.ShellPort: true, b.cfg.TelnetPort: true})
	}
	changed := false
	idle := time.Duration(b.cfg.SessionIdleMin) * time.Minute
	for id, s := range b.sessions {
		last := s.start
		if n := len(s.times); n > 0 {
			last = s.times[n-1]
		}
		switch {
		case !s.oneOff && now.Sub(last) >= idle:
			b.endSession(id, "idle")
			changed = true
		case b.tcpLive != nil && !hasLiveConn(b.tcpLive, s, b.cfg):
			b.endSession(id, "lost")
			changed = true
		}
	}
	if changed {
		b.sendLive()
	}
}

// hasLiveConn says the session's TCP connection is still established. When the
// address cannot be parsed it answers true: no killing on doubt.
func hasLiveConn(remotes map[netip.Addr]map[int]bool, s *session, cfg config) bool {
	a, err := netip.ParseAddr(s.ip)
	if err != nil {
		return true
	}
	port := cfg.ShellPort
	if s.proto == "telnet" {
		port = cfg.TelnetPort
	}
	return remotes[a][port]
}

// readTCPRemotes lists the remote addresses of established connections to the
// given local ports, from /proc/net/tcp{,6}. nil means "could not read at all":
// callers must not close anything on that answer. Reassignable for tests.
var readTCPRemotes = func(ports map[int]bool) map[netip.Addr]map[int]bool {
	out := map[netip.Addr]map[int]bool{}
	ok := parseProcNet("/proc/net/tcp", false, ports, out)
	ok = parseProcNet("/proc/net/tcp6", true, ports, out) || ok
	if !ok {
		return nil
	}
	return out
}

func parseProcNet(path string, v6 bool, ports map[int]bool, out map[netip.Addr]map[int]bool) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header line
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "01" { // 01 = ESTABLISHED
			continue
		}
		_, lp, ok := splitHexAddr(f[1], v6)
		if !ok || !ports[lp] {
			continue
		}
		a, _, ok := splitHexAddr(f[2], v6)
		if !ok {
			continue
		}
		a = a.Unmap()
		if out[a] == nil {
			out[a] = map[int]bool{}
		}
		out[a][lp] = true
	}
	return true
}

// splitHexAddr parses the "hexIP:hexPort" fields of /proc/net/tcp{,6}.
func splitHexAddr(s string, v6 bool) (netip.Addr, int, bool) {
	hi, hp, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(hp, 16, 32)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(hi)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !v6 {
		if len(raw) != 4 {
			return netip.Addr{}, 0, false
		}
		return netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]}), int(port), true
	}
	if len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < 16; i += 4 { // the file prints each 32-bit word little-endian
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return netip.AddrFrom16([16]byte(raw)), int(port), true
}

// ---------- a human behind the keyboard ----------

// reHumanClient matches SSH clients that are terminals for people (PuTTY and its
// kin); bots come in through libraries (libssh, paramiko, Go, JSch).
var reHumanClient = regexp.MustCompile(`(?i)putty|kitty|securecrt|mobaxterm|openssh_for_windows|teraterm|tera ?term|zoc`)

// markHuman flags the session and the profile as driven by a person, remembering
// why (the dossier and the live view show it). With HUMAN_BAN the human is banned
// on the spot instead of left playing. Call with b.mu held.
func (b *brain) markHuman(s *session, why string) {
	s.humanWhy = addUnique(s.humanWhy, why, 6)
	p := b.profile(s.ip)
	p.HumanWhy = addUnique(p.HumanWhy, why, 6)
	if !p.Tags["human"] { // first flag: count it and promote the card
		p.Tags["human"] = true
		b.wk.ai("human")
		b.reclassify(p)
	}
	if b.cfg.HumanBan {
		go b.banTrap(s.ip, "a human is driving the fake shell", s.proto)
	}
}

// ---------- HTTP ----------

func (b *brain) banRoutes(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("/api/ban", auth(func(w http.ResponseWriter, r *http.Request) {
		// POST with the X-Atlas header: a page on another site cannot send it
		// without a CORS preflight we never answer.
		if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" {
			http.Error(w, `{"error":"use POST from the dashboard"}`, http.StatusMethodNotAllowed)
			return
		}
		var q struct{ IP, Duration, Reason string }
		json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&q)
		err := b.manualBan(strings.TrimSpace(q.IP), strings.TrimSpace(q.Duration), q.Reason)
		w.Header().Set("content-type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/unban", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" {
			http.Error(w, `{"error":"use POST from the dashboard"}`, http.StatusMethodNotAllowed)
			return
		}
		var q struct{ IP string }
		json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&q)
		err := b.unban(strings.TrimSpace(q.IP))
		w.Header().Set("content-type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
}
