package main

// Intelligence on the attackers: a timeline and a command log per attacker, botnet
// families (attackers that share a dropper, a password list, a script or an image),
// the dossier of one attacker, and reports to AbuseIPDB.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Beat is one line of an attacker's timeline.
type Beat struct {
	T   string `json:"t"`
	Msg string `json:"msg"`
}

// ---------- per-attacker records ----------

func (p *Profile) beat(t, msg string) {
	if n := len(p.Timeline); n > 0 && p.Timeline[n-1].Msg == msg {
		p.Timeline[n-1].T = t
		return
	}
	p.Timeline = append(p.Timeline, Beat{T: t, Msg: cut(msg, 160)})
	if len(p.Timeline) > 80 {
		p.Timeline = p.Timeline[len(p.Timeline)-80:]
	}
}

var reURLHost = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://([a-z0-9.-]+|\[[0-9a-f:]+\])`)
var reURLFull = regexp.MustCompile(`(?i)\bhttps?://[^\s'"<>&|;)]+`)
var reTftpHost = regexp.MustCompile(`(?i)\btftp\b[^;|&]*?\s((?:\d{1,3}\.){3}\d{1,3})\b`)

// reDropped and reRan find the files an attacker writes (redirect, dd, tee,
// cp, curl/wget -o) and the ones it launches. Special files and our own bait
// are left out: those are not its IOCs.
var reDropped = regexp.MustCompile(`(?:>>? *|dd [^;&|]*\bof=|\btee +|\b(?:cp|scp|rsync)(?: [^;&|]*)? +|\b(?:wget|curl)\b[^;&|]*? [-]O?o? +)([~./\w][\w.~/-]*)`)
var reRan = regexp.MustCompile(`(?:^|[;&|]+\s*|\bnohup +|\bsetsid +)((?:\.?/|~[/\w.-]*|/tmp/|/var/tmp/|/dev/shm/|/run/|/var/\.|/\.|\.)[\w.+-][\w.+-]*)`)

// reInterp catches `perl elox2`: a bare file name handed to an interpreter.
var reInterp = regexp.MustCompile(`\b(?:env|sh|bash|dash|perl|python[0-9.]*|php|ruby|node) +((?:\.?/|~[/\w.-]*|/tmp/|/var/tmp/|/dev/shm/|/run/|/var/\.|/\.|\.|[\w])[\w.+-][\w.+-]*)`)

// reUserPass finds `user:password` pairs fed to chpasswd — piped or from a
// here-doc (the body lines arrive as bare commands, see chpwDelim below).
var reUserPass = regexp.MustCompile(`\b([a-z_][a-z0-9_.-]{0,31}):([^\s:'"\\]{1,64})\b`)

// reEchoBlob catches `echo -e "old\nnew\nnew" | passwd` and
// `echo 'u:p' | chpasswd`: the quoted blob carrying the new password.
var reEchoBlob = regexp.MustCompile(`\becho\s+(?:-[a-zA-Z]+\s+)*['"]([^'"]{2,200})['"]`)

// reUsermodP catches `usermod -p 'HASH' user` — the hash is still theirs.
var reUsermodP = regexp.MustCompile(`\busermod\b[^;|&]*?-p\s+'?([^'\s]+)'?\s+([a-z_][\w.-]*)`)

// reMarker catches script progress beacons: `echo __RP_A__`,
// `printf "___GSCAN_END___"`. Only an echo/printf argument counts — the same
// token used as a here-doc delimiter is syntax, not a marker.
var reMarker = regexp.MustCompile(`\b(?:echo|printf)\s+(?:-[a-zA-Z]+\s+)*["']?(_{2,3}[A-Z][A-Z0-9_]{2,}_{0,3})["']?\s*$`)

// reMarkerSep splits a line into its simple commands for the marker scan.
var reMarkerSep = regexp.MustCompile(`;|&&|\|\||\n`)

// markerExclude are tokens too generic to pin a family on.
var markerExclude = map[string]bool{
	"__EOF__": true, "__EOL__": true, "__END__": true, "__DONE__": true,
	"__EXIT__": true, "__QUIT__": true, "__STOP__": true, "__PASS__": true,
	"__FAIL__": true, "__TRUE__": true, "__FALSE__": true, "__NULL__": true,
	"__INIT__": true, "__MAIN__": true, "__FILE__": true, "__LINE__": true,
	"__DATE__": true, "__TIME__": true, "__GPW__": true,
}

func fileIOC(p string) (string, bool) {
	p = strings.Trim(p, `"'`)
	if p == "" || strings.HasPrefix(p, "-") {
		return "", false
	}
	base := path.Base(p)
	if strings.HasPrefix(p, "/dev/") || strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") ||
		strings.HasPrefix(p, "/srv/") || strings.HasPrefix(p, "/etc/atlas") || base == "authorized_keys" {
		return "", false
	}
	if base == "" || base == "." || base == ".." || len(base) > 60 {
		return "", false
	}
	return p, true
}

const cmdlogMax = 80

// payloadsIn lists the files a command writes or launches.
func payloadsIn(cmd string) []string {
	var out []string
	for _, re := range []*regexp.Regexp{reDropped, reRan, reInterp} {
		for _, m := range re.FindAllStringSubmatch(cmd, -1) {
			if f, ok := fileIOC(m[1]); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

// trackCmd keeps the attacker's commands in order and the hosts it downloads from.
func (p *Profile) trackCmd(cmd string) { p.trackAs("", cmd) }

// trackAs is trackCmd with a label such as "adb> ", which is only for the log: read as
// part of the command, its ">" would be a redirection.
func (p *Profile) trackAs(label, cmd string) {
	logged := cut(label+cmd, 200)
	full := cut(cmd, 4000) // takeover IOCs (markers, keys) sit late on long one-liners
	cmd = cut(cmd, 200)
	now := time.Now().UTC().Format(time.RFC3339)
	// a pending here-doc body eats lines verbatim until its delimiter —
	// `chpasswd <<'X'` then `user:pw` lines, or `passwd <<X` then pw lines
	if p.chpwDelim != "" {
		if cmd == p.chpwDelim {
			if p.chpwKind == "passwd" {
				p.learnPipedPasswd(p.chpwBody, now)
			}
			p.chpwDelim, p.chpwKind, p.chpwBody = "", "", nil
		} else {
			p.chpwBody = append(p.chpwBody, cmd)
			if p.chpwKind == "chpasswd" {
				p.learnUserPassLine(cmd, now)
			}
		}
		return // body lines are not commands: nothing else extracts from them
	}
	if d := chpwDelimOf(cmd); d != "" {
		p.chpwDelim = d
		if strings.Contains(cmd, "passwd") && !strings.Contains(cmd, "chpasswd") {
			p.chpwKind = "passwd"
		} else {
			p.chpwKind = "chpasswd"
		}
	}
	if n := len(p.Cmdlog); n == 0 || p.Cmdlog[n-1] != logged {
		p.Cmdlog = append(p.Cmdlog, logged)
		if len(p.Cmdlog) > cmdlogMax {
			p.Cmdlog = p.Cmdlog[len(p.Cmdlog)-cmdlogMax:]
		}
	}
	var hosts []string
	for _, m := range reURLHost.FindAllStringSubmatch(cmd, -1) {
		hosts = append(hosts, m[1])
	}
	for _, m := range reTftpHost.FindAllStringSubmatch(cmd, -1) {
		hosts = append(hosts, m[1])
	}
	for _, h := range hosts {
		h = strings.ToLower(strings.Trim(h, "[]"))
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified())) {
			continue // our own breadcrumbs, or nothing
		}
		p.Hosts = addUnique(p.Hosts, h, 12)
	}
	for _, u := range publicURLs(full) {
		if !slices.Contains(p.URLs, u) {
			p.URLs = addUnique(p.URLs, u, urlsPerText)
		}
	}
	for _, e := range reEmail.FindAllString(cmd, 4) {
		if !slices.Contains(p.Emails, e) {
			p.Emails = addUnique(p.Emails, cut(e, 60), 8)
		}
	}
	for _, a := range renamedDownloaders(full) {
		if v := cut(a.String(), 60); !slices.Contains(p.Downloaders, v) {
			p.Downloaders = addUnique(p.Downloaders, v, 8)
			p.beat(now, "used a renamed "+a.Tool+" ("+cut(a.Name, 32)+")")
		}
	}
	for _, k := range plantedKeys(full) { // an RSA key alone is longer than cmd
		fp := k.Algo + " " + k.FP
		if !slices.Contains(p.Keys, fp) {
			p.Keys = addUnique(p.Keys, fp, 12)
			p.beat(now, "planted an SSH key ("+fp+")")
		}
	}
	for _, f := range payloadsIn(cmd) {
		if !slices.Contains(p.Payloads, f) {
			p.Payloads = addUnique(p.Payloads, f, 20)
			p.beat(now, "dropped "+f)
		}
	}
	p.trackTakeover(full, now)
}

// chpwDelimOf returns the delimiter when the command opens a heredoc into
// passwd/chpasswd (e.g. `chpasswd <<'__GPW__'`, `passwd <<-EOF`).
func chpwDelimOf(cmd string) string {
	if !strings.Contains(cmd, "<<") {
		return ""
	}
	if !strings.Contains(cmd, "passwd") && !strings.Contains(cmd, "chpasswd") {
		return ""
	}
	i := strings.Index(cmd, "<<")
	d := strings.TrimSpace(cmd[i+2:])
	d = strings.TrimPrefix(d, "-")
	return strings.Trim(strings.TrimSpace(strings.Fields(d + " ")[0]), `'"`)
}

// trackTakeover pulls the strong IOCs of a box-takeover run out of one
// command line: passwords it sets, keys it plants (handled above), markers
// it prints, history it disables.
func (p *Profile) trackTakeover(cmd string, now string) {
	lc := strings.ToLower(cmd)
	// `echo 'user:pw' | chpasswd` / `printf 'u:p\nu2:p2' | chpasswd -e`
	if strings.Contains(lc, "chpasswd") && !strings.Contains(cmd, "<<") {
		if m := reEchoBlob.FindStringSubmatch(cmd); m != nil {
			for _, l := range strings.Split(m[1], `\n`) {
				p.learnUserPassLine(l, now)
			}
		}
	}
	// `echo -e "old\nnew\nnew" | passwd` (also `| passwd | bash` etc.)
	if strings.Contains(lc, "passwd") && !strings.Contains(lc, "chpasswd") && strings.Contains(cmd, "|") {
		if m := reEchoBlob.FindStringSubmatch(cmd); m != nil {
			p.learnPipedPasswd(strings.Split(m[1], `\n`), now)
		}
	}
	// `usermod -p 'hash' user`
	if m := reUsermodP.FindStringSubmatch(cmd); m != nil {
		p.learnSetPW(m[2], m[1], now, true)
	}
	// `echo __TOKEN__` script markers
	for _, seg := range reMarkerSep.Split(cmd, -1) {
		m := reMarker.FindStringSubmatch(strings.TrimSpace(seg))
		if m == nil || markerExclude[m[1]] || slices.Contains(p.Markers, m[1]) {
			continue
		}
		p.Markers = addUnique(p.Markers, m[1], 16)
		p.beat(now, "printed marker "+m[1])
	}
}

// learnUserPassLine records one `user:pw` pair (a chpasswd body line or an
// echo arg) as a set-password IOC.
func (p *Profile) learnUserPassLine(l, now string) {
	m := reUserPass.FindStringSubmatch(strings.TrimSpace(l))
	if m == nil || strings.Contains(m[2], "$") || strings.ContainsAny(m[1], "/") {
		return
	}
	p.learnSetPW(m[1], m[2], now, false)
}

// learnPipedPasswd works out the new password of `echo -e "…" | passwd`:
// root retypes it twice (last two equal lines); a non-root repeats it after
// the current one (three lines, last two equal).
func (p *Profile) learnPipedPasswd(lines []string, now string) {
	if len(lines) >= 2 && lines[len(lines)-1] == lines[len(lines)-2] && lines[len(lines)-1] != "" {
		p.learnSetPW("root", lines[len(lines)-1], now, false)
	}
}

// learnSetPW stores an attacker-set password: the masked form for the
// dossier, its digest for the family key (the same digest the fake shell
// persists — either channel produces the same identity).
func (p *Profile) learnSetPW(user, pw, now string, isHash bool) {
	sum := sha256.Sum256([]byte(pw))
	dig := hex.EncodeToString(sum[:])
	entry := user + "=" + dig
	if !weakSetPW(pw, isHash) && !slices.Contains(p.SetPWD, entry) {
		p.SetPWD = addUnique(p.SetPWD, entry, 16)
	}
	shown := pw
	if len(shown) > 24 {
		shown = shown[:24]
	}
	mask := user + "=" + shown
	if !isHash {
		// mask the tail like `jhF5…`: keep the first four chars only
		if len(pw) > 4 {
			mask = user + "=" + pw[:4] + "…"
		} else {
			mask = user + "=" + pw + "…"
		}
	}
	if !slices.Contains(p.SetPW, mask) {
		p.SetPW = addUnique(p.SetPW, cut(mask, 40), 16)
		p.beat(now, "set a password on "+user+" ("+mask+")")
	}
}

func (p *Profile) trackPass(userPass string) {
	if strings.Contains(userPass, threadHidden) { // the same stars for everybody: they join nobody
		return
	}
	p.Passlog = addUnique(p.Passlog, cut(userPass, 60), 60)
}

// ---------- botnet families ----------

type Family struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Size      int              `json:"size"`
	Countries int              `json:"countries"`
	First     string           `json:"first"`
	Last      string           `json:"last"`
	Traits    []FamilyTrait    `json:"traits"`
	Members   []map[string]any `json:"members"`
}

type FamilyTrait struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
	N     int    `json:"n"`
}

var familyAdj = []string{"Crimson", "Rusty", "Hollow", "Silent", "Feral", "Neon", "Cobalt", "Grim", "Static", "Molten", "Pale", "Hungry", "Toxic", "Frozen", "Shadow", "Iron"}
var familyNoun = []string{"Hydra", "Swarm", "Locust", "Kraken", "Jackal", "Hive", "Wraith", "Mantis", "Viper", "Golem", "Leech", "Raven", "Lamprey", "Spider", "Ghoul", "Wasp"}

var reDigits = regexp.MustCompile(`[0-9]+`)

// base images everyone pulls say nothing about who pulled them
var reBaseImage = regexp.MustCompile(`^(?:docker\.io/)?(?:library/)?(?:alpine|ubuntu|debian|busybox|centos|fedora|nginx|python|node|golang)(?::[\w.-]+)?$`)

// keys lists the fingerprints of one attacker. Two attackers that share one are kin.
func familyKeys(p *Profile) []string {
	var k []string
	for _, h := range p.Hosts {
		k = append(k, "host:"+h)
	}
	for _, pw := range p.Passlog {
		k = append(k, "pw:"+pw)
	}
	if len(p.Cmdlog) >= 3 {
		var norm []string
		for _, c := range p.Cmdlog[:3] {
			norm = append(norm, reDigits.ReplaceAllString(reURLHost.ReplaceAllString(c, "URL"), "0"))
		}
		k = append(k, "script:"+strings.Join(norm, " ⏎ "))
	}
	for _, im := range p.Images {
		if !reBaseImage.MatchString(im) {
			k = append(k, "image:"+im)
		}
	}
	for _, fp := range p.Keys {
		k = append(k, "sshkey:"+fp)
	}
	for _, d := range p.Downloaders {
		name, _, _ := strings.Cut(d, " (")
		k = append(k, "dlalias:"+name)
	}
	for _, sp := range p.SetPWD {
		// the password, not the account, is the crew's fingerprint: the
		// same one planted on root and on superset is the same operator
		_, dig, _ := strings.Cut(sp, "=")
		if !weakDigest[dig] {
			k = append(k, "setpw:"+dig)
		}
	}
	for _, mk := range p.Markers {
		k = append(k, "marker:"+mk)
	}
	for _, t := range p.Tools {
		k = append(k, "tool:"+t)
	}
	return k
}

func (b *brain) computeFamilies() []*Family {
	var ps []*Profile
	for _, p := range b.S.Profiles {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].IP < ps[j].IP })
	keysOf := make([][]string, len(ps))
	freq := map[string]int{}
	withTraits := 0
	for i, p := range ps {
		keysOf[i] = familyKeys(p)
		if len(keysOf[i]) > 0 {
			withTraits++
		}
		for _, k := range keysOf[i] {
			freq[k]++
		}
	}
	// a key shared by too many attackers says nothing (everyone tries root / 123456)
	limit := withTraits / 8
	if limit < 3 {
		limit = 3
	}
	useful := func(k string) bool {
		n := freq[k]
		if n < 2 {
			return false
		}
		if strings.HasPrefix(k, "pw:") {
			return n <= limit
		}
		return n <= withTraits*2/5 || withTraits < 6
	}
	parent := make([]int, len(ps))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	owner := map[string]int{}
	for i, ks := range keysOf {
		for _, k := range ks {
			if !useful(k) {
				continue
			}
			if j, ok := owner[k]; ok {
				parent[find(i)] = find(j)
			} else {
				owner[k] = i
			}
		}
	}
	groups := map[int][]int{}
	for i := range ps {
		groups[find(i)] = append(groups[find(i)], i)
	}
	for _, p := range ps {
		p.Family = ""
	}
	var out []*Family
	for _, idx := range groups {
		if len(idx) < 2 {
			continue
		}
		shared := map[string]int{}
		for _, i := range idx {
			for _, k := range keysOf[i] {
				if useful(k) {
					shared[k]++
				}
			}
		}
		anchor := ""
		for k, n := range shared {
			if n >= 2 && (anchor == "" || n > shared[anchor] || (n == shared[anchor] && k < anchor)) {
				anchor = k
			}
		}
		h := fnv.New32a()
		h.Write([]byte(anchor))
		sum := h.Sum32()
		f := &Family{ID: fmt.Sprintf("%08x", sum), Name: familyAdj[sum%16] + " " + familyNoun[(sum/16)%16], Size: len(idx)}
		cc := map[string]bool{}
		for _, i := range idx {
			p := ps[i]
			p.Family = f.Name
			cc[p.CC] = true
			if f.First == "" || p.First < f.First {
				f.First = p.First
			}
			if p.Last > f.Last {
				f.Last = p.Last
			}
		}
		f.Countries = len(cc)
		for k, n := range shared {
			if n < 2 {
				continue
			}
			kind, val, _ := strings.Cut(k, ":")
			f.Traits = append(f.Traits, FamilyTrait{Kind: kind, Value: val, N: n})
		}
		sort.Slice(f.Traits, func(i, j int) bool {
			if f.Traits[i].N != f.Traits[j].N {
				return f.Traits[i].N > f.Traits[j].N
			}
			return f.Traits[i].Kind+f.Traits[i].Value < f.Traits[j].Kind+f.Traits[j].Value
		})
		if len(f.Traits) > 6 {
			f.Traits = f.Traits[:6]
		}
		sort.Slice(idx, func(a, c int) bool { return ps[idx[a]].Last > ps[idx[c]].Last })
		for _, i := range idx {
			p := ps[i]
			d := speciesByID(p.Species)
			f.Members = append(f.Members, map[string]any{"ip": p.IP, "name": p.Name, "species": d.Name, "speciesId": d.ID, "rarity": d.Rarity, "cc": p.CC, "country": p.Country})
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Size != out[j].Size {
			return out[i].Size > out[j].Size
		}
		return out[i].Last > out[j].Last
	})
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

var traitLabel = map[string]string{"host": "same dropper host", "pw": "same rare password", "script": "same opening script", "image": "same Docker image", "key": "same planted SSH key", "sshkey": "same planted SSH key", "setpw": "same password it set", "marker": "same script marker", "tool": "same known program"}

func familiesView(fs []*Family, public bool) []map[string]any {
	out := make([]map[string]any, 0, len(fs))
	for _, f := range fs {
		var traits []map[string]any
		for _, t := range f.Traits {
			tr := map[string]any{"kind": t.Kind, "label": traitLabel[t.Kind], "n": t.N}
			if !public {
				tr["value"] = t.Value
			} else if t.Kind == "image" || t.Kind == "tool" {
				tr["value"] = sanitize(t.Value)
			}
			traits = append(traits, tr)
		}
		var members []map[string]any
		for i, m := range f.Members {
			if i == 40 {
				break
			}
			c := map[string]any{}
			for k, v := range m {
				c[k] = v
			}
			if public {
				c["ip"] = maskIP(fmt.Sprint(m["ip"]))
			}
			members = append(members, c)
		}
		out = append(out, map[string]any{"id": f.ID, "name": f.Name, "size": f.Size, "countries": f.Countries, "first": f.First, "last": f.Last,
			"traits": traits, "members": members})
	}
	return out
}

func (b *brain) familiesTick() {
	b.mu.Lock()
	defer b.mu.Unlock()
	fs := b.computeFamilies()
	j, _ := json.Marshal(fs)
	if string(j) == b.familiesJSON {
		return
	}
	known := map[string]bool{}
	for _, f := range b.families {
		known[f.ID] = true
	}
	if b.families != nil {
		for _, f := range fs {
			if !known[f.ID] && f.Size >= 3 {
				b.toast("species", "New botnet family", fmt.Sprintf("%s: %d attackers working together", f.Name, f.Size), 0)
			}
		}
	}
	b.families, b.familiesJSON = fs, string(j)
	b.broadcast("families", familiesView(fs, false), familiesView(fs, true))
}

// ---------- dossier ----------

// transcript gathers the commands and full outputs this IP produced in what the
// brain still holds: its open shell sessions, the one-off group, the last
// finished replay and its newest boss fight. At most 120 commands, newest last.
// Call with b.mu held.
func (b *brain) transcript(ip string) []Cmd {
	var out []Cmd
	var live []*session
	for _, s := range b.sessions {
		if s.ip == ip {
			live = append(live, s)
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i].start.Before(live[j].start) })
	for _, s := range live {
		out = append(out, s.cmds...)
	}
	if d := b.direct[ip]; d != nil {
		out = append(out, d.cmds...)
	}
	if b.S.ReplayIP == ip {
		out = append(out, b.S.Replay...)
	}
	for _, f := range b.S.Bosses {
		if f.IP == ip {
			out = append(out, f.Cmds...)
			break
		}
	}
	if len(out) > 120 {
		out = out[len(out)-120:]
	}
	// planted passwords never leave the brain in clear (see maskSetPWLines)
	lines := make([]string, len(out))
	for i, c := range out {
		lines[i] = c.Cmd
	}
	masked := maskSetPWLines(lines)
	res := make([]Cmd, len(out))
	for i, c := range out {
		c.Cmd = masked[i]
		res[i] = c
	}
	return res
}

func (b *brain) findProfile(ip string) *Profile {
	if p := b.S.Profiles[ip]; p != nil {
		return p
	}
	for _, t := range b.S.Trophies {
		if t.IP == ip {
			p := t.Profile
			return &p
		}
	}
	return nil
}

func (b *brain) dossier(ip string) map[string]any {
	p := b.findProfile(ip)
	if p == nil {
		return b.feedDossier(ip)
	}
	d := speciesByID(p.Species)
	pw := p.Passlog
	if len(pw) == 0 {
		pw = p.Passwords
	}
	cmds := p.Cmdlog
	if len(cmds) == 0 {
		cmds = p.Sample
	}
	var tags []string
	for t, on := range p.Tags {
		if s := speciesByID(t); on && s.ID == t {
			tags = append(tags, s.Name)
		}
	}
	sort.Strings(tags)
	tl := make([]Beat, len(p.Timeline))
	for i, x := range p.Timeline {
		tl[len(tl)-1-i] = x
	}
	out := map[string]any{"ip": p.IP, "name": p.Name, "species": d.Name, "speciesId": d.ID, "rarity": d.Rarity, "desc": d.Desc,
		"country": p.Country, "cc": p.CC, "first": p.First, "last": p.Last, "traps": p.Traps, "tarpitSec": p.TarpitSec,
		"logins": p.Logins, "cmds": p.Cmds, "passwords": pw, "commands": maskSetPWLines(cmds), "transcript": b.transcript(ip),
		"hosts": p.Hosts, "images": p.Images, "keys": p.Keys, "payloads": p.Payloads, "downloaders": p.Downloaders, "samples": b.samplesOf(p.IP),
		"setpw": p.SetPW, "markers": p.Markers, "tools": p.Tools, "fwAllowed": p.FwAllowed,
		"urls": p.URLs, "urlInfo": b.urlViews(p), "urlhausKey": b.cfg.URLhausKey != "", "emails": p.Emails,
		"galah": p.GalahPaths, "gopot": p.GoPotPaths, "gopotHeld": p.GoPotHeld,
		"client": p.Client, "tags": tags, "timeline": tl, "banned": b.banned[ip] || b.pushed[ip],
		"reported": p.Reported, "abuseScore": p.AbuseScore, "node": b.cfg.NodeName,
		"intents": intentLabels(p.Intents)}
	// the registry's country (cached RDAP), shown only when GeoIP disagrees
	if a, ok := publicAddr(p.IP); ok {
		if n := b.cachedNet(a); n != nil {
			if r := strings.ToUpper(strings.TrimSpace(n.Country)); len(r) == 2 && r != strings.ToUpper(p.CC) && p.CC != "" && p.CC != "??" {
				out["regcc"] = r
			}
		}
	}
	if c := b.canaryOf(p.IP); c != nil {
		out["canary"] = c
	}
	if p.ThirdHost {
		out["reached"] = floorNames[2]
	} else if p.SecondHost {
		out["reached"] = floorNames[1]
	}
	if t := b.threadOf(p.IP); t != nil {
		out["thread"] = t
	}
	if l := b.letOf(p.IP); l != nil {
		out["letin"] = l
	}
	if len(p.HumanWhy) > 0 {
		out["human"] = p.HumanWhy
	}
	if p.Family != "" {
		for _, f := range b.families {
			if f.Name == p.Family {
				var peers []string
				for _, m := range f.Members {
					if s := fmt.Sprint(m["ip"]); s != ip && len(peers) < 12 {
						peers = append(peers, s)
					}
				}
				out["family"] = map[string]any{"name": f.Name, "size": f.Size, "peers": peers}
			}
		}
	}
	cats, comment := abuseReport(p)
	var catNames []string
	for _, c := range cats {
		catNames = append(catNames, abuseCatName[c])
	}
	out["abuse"] = map[string]any{"enabled": b.cfg.AbuseKey != "", "categories": catNames, "comment": comment,
		"contact": p.AbuseContact, "net": p.NetName}
	return out
}

// feedDossier is the dossier of an IP the traps never profiled but the feed shows,
// such as one CrowdSec banned on the real SSH: what the feed says, and no report,
// since there is nothing of ours to report it for.
func (b *brain) feedDossier(ip string) map[string]any {
	var tl []Beat
	var first, last, country, cc string
	banned := b.banned[ip] || b.pushed[ip]
	for _, e := range b.S.Feed {
		if e.IP != ip {
			continue
		}
		tl = append(tl, Beat{T: e.T, Msg: e.Msg})
		if first == "" || e.T < first {
			first = e.T
		}
		if e.T > last {
			last = e.T
		}
		if country == "" {
			country, cc = e.Country, e.CC
		}
		if strings.Contains(e.Msg, "banned") {
			banned = true
		}
	}
	if len(tl) == 0 {
		return nil
	}
	sort.SliceStable(tl, func(i, j int) bool { return tl[i].T > tl[j].T })
	return map[string]any{"ip": ip, "name": "Not seen by the traps", "species": "Outside the traps", "speciesId": "",
		"rarity": "common", "country": country, "cc": cc, "first": first, "last": last, "timeline": tl,
		"transcript": b.transcript(ip),
		"banned":     banned, "node": b.cfg.NodeName, "seenOnly": true,
		"abuse": map[string]any{"enabled": false, "categories": []string{}, "comment": ""}}
}

// fullDossier is the dossier with what the address did on the real services. When the card
// is gone, or there never was one, it is made from the event log. Not with b.mu held.
func (b *brain) fullDossier(ip string) map[string]any {
	real := b.realPathOf(clean(ip))
	b.mu.Lock()
	d, card := b.dossier(ip), b.findProfile(ip) != nil
	b.mu.Unlock()
	if !card {
		if cip := clean(ip); cip != "" {
			if evs := b.hist.eventsOf(cip, 80); len(evs) > 0 || real != nil {
				d = b.logDossier(cip, evs, real, d)
			}
		}
	}
	if real != nil && d != nil {
		d["real"] = real
	}
	return d
}

// logDossier builds on feed, the dossier the live feed gave (nil when it had nothing).
func (b *brain) logDossier(ip string, evs []Event, real *realPath, feed map[string]any) map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := feed
	if d == nil {
		d = map[string]any{"ip": ip, "name": "Not seen by the traps", "species": "Outside the traps", "speciesId": "",
			"rarity": "common", "country": b.geo[ip].Name, "cc": b.geo[ip].CC, "banned": b.banned[ip] || b.pushed[ip],
			"node": b.cfg.NodeName, "seenOnly": true, "timeline": []Beat{}}
		if real == nil || !real.Own && !real.Allowed { // nobody is asked about the owner's own address
			d["abuse"] = map[string]any{"enabled": false, "categories": []string{}, "comment": ""}
		}
	}
	if len(evs) == 0 {
		return d
	}
	tl := make([]Beat, len(evs))
	for i, e := range evs {
		tl[i] = Beat{T: e.T, Msg: e.Msg}
		if trapEvent(e) {
			d["name"], d["species"], d["gone"] = "Card no longer kept", "Seen by the traps", true
		}
		if s, _ := d["country"].(string); s == "" {
			d["country"], d["cc"] = e.Country, e.CC
		}
	}
	d["timeline"], d["first"], d["last"] = tl, evs[len(evs)-1].T, evs[0].T
	return d
}

// ---------- AbuseIPDB ----------

var abuseCatName = map[int]string{14: "Port Scan", 15: "Hacking", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack", 22: "SSH", 23: "IoT Targeted"}

// abuseReport builds the categories and the comment of a report from what the attacker
// did. The comment is written by us, never copied from the attacker, and names no host.
func abuseReport(p *Profile) ([]int, string) {
	cat := map[int]bool{}
	var did []string
	if p.Logins > 0 {
		cat[18] = true
		if p.Tags["iot"] {
			cat[23] = true
			did = append(did, fmt.Sprintf("Telnet brute force (%d login attempts)", p.Logins))
		} else {
			cat[22] = true
			did = append(did, fmt.Sprintf("SSH brute force (%d login attempts)", p.Logins))
		}
	} else if p.TarpitSec > 0 || p.Traps > 0 {
		cat[14], cat[22] = true, true
		did = append(did, "SSH scanning")
	}
	if p.Cmds > 0 {
		cat[15] = true
		did = append(did, fmt.Sprintf("%d command%s in a honeypot", p.Cmds, map[bool]string{true: "s"}[p.Cmds != 1]))
	}
	add := func(tag string, cats []int, what string) {
		if p.Tags[tag] {
			for _, c := range cats {
				cat[c] = true
			}
			did = append(did, what)
		}
	}
	add("miner", []int{15, 20}, "tried to install a cryptominer")
	add("botnet", []int{15, 20}, "tried to recruit the host into a botnet")
	add("dropper", []int{15}, "downloaded and ran a payload")
	add("squatter", []int{15}, "tried to plant persistence")
	add("thief", []int{15}, "went for credentials")
	add("sessions", []int{15}, "stole a messaging session or text messages")
	add("eraser", []int{15}, "tried to erase logs")
	add("hijacker", []int{15, 20}, "abused an exposed Docker API")
	add("hammer", []int{18, 21}, "WordPress login brute force")
	add("secrets", []int{21}, "probed for .env and config files")
	add("crawler", []int{19}, "aggressive crawling")
	add("ransom", []int{15}, "wiped a database and left a ransom note")
	add("heist", []int{15}, "tried to drain an Ethereum wallet")
	add("llmjacker", []int{15}, "tried to steal AI compute or use a stolen AI key")
	add("raider", []int{15}, "dumped a vector database")
	add("aiop", []int{15}, "attack driven by an AI agent")
	add("agent", []int{15}, "AI agent abusing MCP tools")
	if len(cat) == 0 {
		cat[15] = true
		did = append(did, "hit a honeypot")
	}
	var cats []int
	for c := range cat {
		cats = append(cats, c)
	}
	sort.Ints(cats)
	comment := "Honeypot (ATLAS//ICE): " + strings.Join(did, "; ") + "."
	if len(comment) > 1000 {
		comment = comment[:1000]
	}
	return cats, comment
}

var abuseClient = &http.Client{Timeout: 20 * time.Second}

// report sends one attacker to AbuseIPDB. auto reports respect a daily cap.
func (b *brain) report(ip string, auto bool) (int, error) {
	b.mu.Lock()
	if b.cfg.AbuseKey == "" {
		b.mu.Unlock()
		return 0, fmt.Errorf("AbuseIPDB is not configured: set ABUSEIPDB_KEY")
	}
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() || b.allowed(ip) {
		b.mu.Unlock()
		return 0, fmt.Errorf("this address is not reportable")
	}
	p := b.findProfile(ip)
	if p == nil {
		b.mu.Unlock()
		return 0, fmt.Errorf("unknown attacker")
	}
	if t, err := time.Parse(time.RFC3339, p.Reported); err == nil {
		wait := 16 * time.Minute // AbuseIPDB refuses the same address twice within 15 minutes
		if auto {
			wait = 24 * time.Hour
		}
		if time.Since(t) < wait {
			b.mu.Unlock()
			return 0, fmt.Errorf("already reported %s", ago(t))
		}
	}
	day := time.Now().UTC().Format("2006-01-02")
	if b.S.ReportDay != day {
		b.S.ReportDay, b.S.ReportsToday = day, 0
	}
	if auto && b.S.ReportsToday >= b.cfg.AbuseDaily {
		b.mu.Unlock()
		return 0, fmt.Errorf("daily report cap reached")
	}
	b.S.ReportsToday++
	cats, comment := abuseReport(p)
	b.mu.Unlock()

	var cs []string
	for _, c := range cats {
		cs = append(cs, strconv.Itoa(c))
	}
	form := url.Values{"ip": {ip}, "categories": {strings.Join(cs, ",")}, "comment": {comment}}
	req, _ := http.NewRequest("POST", env("ABUSEIPDB_URL", "https://api.abuseipdb.com/api/v2/report"), strings.NewReader(form.Encode()))
	req.Header.Set("Key", b.cfg.AbuseKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := abuseClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var j struct {
		Data struct {
			Score int `json:"abuseConfidenceScore"`
		} `json:"data"`
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	json.Unmarshal(body, &j)
	if resp.StatusCode >= 300 {
		msg := fmt.Sprintf("AbuseIPDB answered %d", resp.StatusCode)
		if len(j.Errors) > 0 {
			msg += ": " + cut(j.Errors[0].Detail, 160)
		}
		return 0, fmt.Errorf("%s", msg)
	}
	b.mu.Lock()
	if p := b.S.Profiles[ip]; p != nil {
		p.Reported, p.AbuseScore = time.Now().UTC().Format(time.RFC3339), j.Data.Score
	}
	b.S.Reports++
	b.wk.Reports++
	how := "reported to AbuseIPDB"
	if auto {
		how = "reported to AbuseIPDB automatically"
	}
	b.eventK(3, ip, fmt.Sprintf("%s (confidence %d%%)", how, j.Data.Score), "report")
	b.mu.Unlock()
	log.Printf("reported %s to AbuseIPDB (score %d)", ip, j.Data.Score)
	return j.Data.Score, nil
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < 90*time.Second:
		return "just now"
	case d < 90*time.Minute:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	default:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
}

// ---------- HTTP ----------

func (b *brain) intelRoutes(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("/api/dossier", auth(func(w http.ResponseWriter, r *http.Request) {
		ip := r.URL.Query().Get("ip")
		d := b.fullDossier(ip)
		if d != nil { // ban status and RDAP abuse contact read live, outside the lock
			if cip := clean(ip); cip != "" {
				d["ban"] = b.banState(cip)
				if ab, ok := d["abuse"].(map[string]any); ok {
					if ni := b.lookupNet(cip); ni != nil {
						if who, scan := netOwner(ni); scan {
							d["scanner"] = who
						}
						if s, _ := d["country"].(string); s == "" && ni.Country != "" {
							d["cc"], d["country"] = strings.ToUpper(ni.Country), strings.ToUpper(ni.Country)
						}
						ab["contact"], ab["net"], ab["org"], ab["country"], ab["kind"] = ni.Abuse, ni.Name, ni.Org, ni.Country, ni.Kind
					}
					b.mu.Lock()
					ab["mailSubject"], ab["mailBody"] = b.providerReport(cip)
					b.mu.Unlock()
				}
			}
		}
		j, _ := json.Marshal(d)
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		if d == nil {
			w.WriteHeader(http.StatusNotFound)
		}
		w.Write(j)
	}))
	mux.HandleFunc("/api/report", auth(func(w http.ResponseWriter, r *http.Request) {
		// POST with a custom header: a page on another site cannot send this without a CORS preflight we never answer
		if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" {
			http.Error(w, "use POST from the dashboard", http.StatusMethodNotAllowed)
			return
		}
		var q struct{ IP string }
		json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&q)
		score, err := b.report(strings.TrimSpace(q.IP), false)
		w.Header().Set("content-type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "score": score})
	}))
	urlhaus := func(do func(r *http.Request, ip string, urls []string) (map[string]any, error)) http.HandlerFunc {
		return auth(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" {
				http.Error(w, "use POST from the dashboard", http.StatusMethodNotAllowed)
				return
			}
			var q struct {
				IP   string
				URLs []string
			}
			json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&q)
			q.IP = strings.TrimSpace(q.IP)
			out, err := do(r, q.IP, q.URLs)
			if out == nil {
				out = map[string]any{}
			}
			b.mu.Lock()
			out["urlInfo"] = b.urlViews(b.findProfile(q.IP))
			b.mu.Unlock()
			w.Header().Set("content-type", "application/json")
			if err != nil {
				out["error"] = err.Error()
				w.WriteHeader(http.StatusBadRequest)
			}
			json.NewEncoder(w).Encode(out)
		})
	}
	mux.HandleFunc("/api/urlhaus", urlhaus(func(_ *http.Request, ip string, urls []string) (map[string]any, error) {
		sent, said, err := b.reportURLhaus(ip, urls)
		return map[string]any{"sent": append([]string{}, sent...), "said": said}, err
	}))
	mux.HandleFunc("/api/urlhaus/check", urlhaus(func(r *http.Request, ip string, _ []string) (map[string]any, error) {
		return nil, b.checkURLhaus(r.Context(), ip)
	}))
	b.banRoutes(mux, auth)
}

// weakList are passwords too common to tie two crews together.
var weakList = []string{"123456", "12345678", "123456789", "1234567890", "password", "Password1",
	"P@ssw0rd", "admin", "admin123", "root", "root123", "toor", "qwerty", "qwerty123", "111111",
	"000000", "abc123", "1q2w3e4r", "passw0rd", "changeme", "letmein", "welcome", "ubuntu", "test", "test123"}

var weakDigest = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range weakList {
		s := sha256.Sum256([]byte(w))
		m[hex.EncodeToString(s[:])] = true
	}
	return m
}()

// weakSetPW reports a planted password that proves nothing about who set
// it: short, or on the common list. A hash is never weak (it carries a salt).
func weakSetPW(pw string, isHash bool) bool {
	if isHash {
		return false
	}
	return len(pw) < 8 || slices.Contains(weakList, pw)
}

// maskPW keeps the first four characters of a planted password, like the
// "Passwords it set" chips.
func maskPW(pw string) string {
	if len(pw) > 4 {
		return pw[:4] + "…"
	}
	return pw + "…"
}

// maskSetPWLines masks the passwords that command lines plant (chpasswd
// pairs, echo blobs piped into passwd, here-doc bodies), so the dossier and
// the text copied from it never carry one in clear. Hashes stay as they are.
func maskSetPWLines(lines []string) []string {
	out := make([]string, len(lines))
	delim, kind := "", ""
	for i, l := range lines {
		out[i] = l
		if delim != "" {
			if strings.TrimSpace(l) == delim {
				delim = ""
				continue
			}
			if kind == "chpasswd" {
				out[i] = reUserPass.ReplaceAllStringFunc(l, func(m string) string {
					u, pw, _ := strings.Cut(m, ":")
					return u + ":" + maskPW(pw)
				})
			} else {
				out[i] = maskPW(strings.TrimSpace(l))
			}
			continue
		}
		if d := chpwDelimOf(l); d != "" {
			delim, kind = d, "chpasswd"
			if !strings.Contains(l, "chpasswd") {
				kind = "passwd"
			}
			continue
		}
		lc := strings.ToLower(l)
		if !strings.Contains(lc, "passwd") {
			continue
		}
		out[i] = reEchoBlob.ReplaceAllStringFunc(l, func(m string) string {
			sm := reEchoBlob.FindStringSubmatch(m)
			blob := sm[1]
			var parts []string
			for _, p := range strings.Split(blob, `\n`) {
				if u, pw, ok := strings.Cut(p, ":"); ok && strings.Contains(lc, "chpasswd") {
					parts = append(parts, u+":"+maskPW(pw))
				} else if p != "" {
					parts = append(parts, maskPW(p))
				} else {
					parts = append(parts, p)
				}
			}
			return strings.Replace(m, blob, strings.Join(parts, `\n`), 1)
		})
	}
	return out
}
