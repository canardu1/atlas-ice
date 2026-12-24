package main

// Bestiary (attackers as collectible cards), boss fights (a human in the fake shell),
// the weekly wall of shame, and the anonymized public showcase.
// Everything runs with brain.mu held, like the rest of the state.

import (
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------- bestiary ----------

type Profile struct {
	IP        string          `json:"ip"`
	Name      string          `json:"name"`
	Species   string          `json:"species"`
	CC        string          `json:"cc"`
	Country   string          `json:"country"`
	First     string          `json:"first"`
	Last      string          `json:"last"`
	Traps     int             `json:"traps"`
	TarpitSec float64         `json:"tarpitSec"`
	Logins    int             `json:"logins"`
	Passwords []string        `json:"passwords"`
	Cmds      int             `json:"cmds"`
	Sample    []string        `json:"sample"`
	Client    string          `json:"client,omitempty"`
	Maze      int             `json:"maze,omitempty"`
	Dumped    int             `json:"dumped,omitempty"` // fake Elasticsearch records downloaded
	EthProbe  int             `json:"ethProbe,omitempty"`
	Tags      map[string]bool `json:"tags"`
	Counted   map[string]bool `json:"counted"`

	Timeline     []Beat   `json:"timeline,omitempty"`
	Cmdlog       []string `json:"cmdlog,omitempty"`
	Passlog      []string `json:"passlog,omitempty"`
	Hosts        []string `json:"hosts,omitempty"`
	Images       []string `json:"images,omitempty"`
	Keys         []string `json:"keys,omitempty"`         // SSH keys it planted, algo + SHA256 fingerprint
	SetPW        []string `json:"setpw,omitempty"`        // passwords it set (masked: user=ab12…)
	SetPWD       []string `json:"setpwd,omitempty"`       // sha256 digests of user=password, family identity
	Markers      []string `json:"markers,omitempty"`      // __TOKEN__ banners it echoed
	Payloads     []string `json:"payloads,omitempty"`     // files it dropped or ran
	Downloaders  []string `json:"downloaders,omitempty"`  // curl/wget renamed to dodge rules (cd1, wd1)
	Tools        []string `json:"tools,omitempty"`        // known programs it runs (tools.go)
	SecondHost   bool     `json:"secondHost,omitempty"`   // got onto the second fake server
	FwAllowed    []string `json:"fwAllowed,omitempty"`    // addresses it let in through the fake firewall
	FwLocked     bool     `json:"fwLocked,omitempty"`     // closed that firewall to everyone else
	HPCheckAt    int      `json:"hpCheckAt,omitempty"`    // commands typed when it first looked for a honeypot
	URLs         []string `json:"urls,omitempty"`         // full download URLs it tried
	Emails       []string `json:"emails,omitempty"`       // contact emails it left behind
	AbuseContact string   `json:"abuseContact,omitempty"` // RDAP abuse mailbox for its network
	NetName      string   `json:"netName,omitempty"`
	RDAPAt       string   `json:"rdapAt,omitempty"`
	Family       string   `json:"family,omitempty"`
	Reported     string   `json:"reported,omitempty"`
	AbuseScore   int      `json:"abuseScore,omitempty"`
	DockerProbe  int      `json:"dockerProbe,omitempty"`
	HealthProbe  int      `json:"healthProbe,omitempty"`
	chpwDelim    string   `json:"-"` // heredoc delimiter a passwd/chpasswd is collecting
	chpwKind     string   `json:"-"` // "passwd" or "chpasswd"
	chpwBody     []string `json:"-"` // collected heredoc body lines
	BTCProbe     int      `json:"btcProbe,omitempty"`
	Galah        int      `json:"galah,omitempty"`      // requests seen on the Galah LLM honeypot
	GalahPaths   []string `json:"galahPaths,omitempty"` // distinct "METHOD path" it asked Galah for
	GoPot        int      `json:"gopot,omitempty"`      // requests seen on the go-pot tarpit
	GoPotPaths   []string `json:"gopotPaths,omitempty"` // distinct "METHOD path" it asked go-pot for
	GoPotHeld    float64  `json:"gopotHeld,omitempty"`  // longest go-pot stall it sat through, seconds
	MailProbe    int      `json:"mailProbe,omitempty"`  // connects to the fake mail daemons
	FTPProbe     int      `json:"ftpProbe,omitempty"`   // connects to the fake ProFTPD
	ADBProbe     int      `json:"adbProbe,omitempty"`   // connects to the fake Android Debug Bridge
	Intents      []string `json:"intents,omitempty"`    // what it was after (intent.go)
	HumanWhy     []string `json:"humanWhy,omitempty"`
}

type SpeciesStat struct {
	Count  int    `json:"count"`
	First  string `json:"first"`
	Latest string `json:"latest"` // name of the latest specimen
}

type speciesDef struct {
	ID, Name, Rarity, Desc string
	Re                     *regexp.Regexp // matched against shell commands; nil = set by other signals
}

// Highest first: a profile gets the first species whose tag it carries.
var species = []speciesDef{
	{"human", "Human Operator", "legendary", "A real person typing by hand", nil},
	{"aiop", "AI Operator", "legendary", "An autonomous AI agent attacking the server", nil},
	{"agent", "Rogue Agent", "legendary", "An AI agent trying the fake MCP tools", nil},
	{"ransom", "Ransomer", "epic", "Leaves ransom notes in empty databases", nil},
	{"heist", "Heist Crew", "epic", "Tried to drain an unlocked wallet", nil},
	{"prompt", "Prompt Whisperer", "epic", "Tried to talk the AI out of its role", nil},
	{"hijacker", "Container Hijacker", "rare", "Took over the open Docker API", nil},
	{"eraser", "Trace Eraser", "rare", "Covers its tracks", regexp.MustCompile(`(?i)history -[cw]|unset histfile|histfile=/dev/null|hist(file)?size=0|set \+o history|rm -rf /var/log|shred |> ?/var/log|/dev/null.*\.bash_history`)},
	{"squatter", "Squatter", "rare", "Wants to move in for good", regexp.MustCompile(`(?i)crontab|authorized_keys|useradd|adduser|chpasswd|rc\.local|systemctl enable|\.bashrc`)},
	{"sessions", "Session Thief", "rare", "Took a logged-in Telegram or the SMS codes", nil},
	{"thief", "Credential Thief", "rare", "Goes straight for passwords and keys", regexp.MustCompile(`(?i)/etc/shadow|/etc/passwd|id_rsa|\.ssh/|bank_credentials|wallet|\.env\b|\.aws|\.git-credentials`)},
	{"miner", "Crypto Miner", "uncommon", "Wants your CPU for monero", regexp.MustCompile(`(?i)xmrig|minerd|cpuminer|stratum|c3pool|monero|nicehash|\bminer\b`)},
	{"botnet", "Botnet Recruiter", "uncommon", "Signs your server up for a botnet", regexp.MustCompile(`(?i)busybox|tftp|chmod \+?7{3}|\.(arm|arm7|mips|mpsl|x86)\b|/bin/busybox|mirai|ECCHI`)},
	{"secrets", "Secret Hunter", "rare", "Went looking for .env files and keys", nil},
	{"llmjacker", "LLMjacker", "rare", "Steals AI compute or AI keys", nil},
	{"raider", "Vector Raider", "rare", "Dumps AI vector databases", nil},
	{"sleeper", "Tarpit Sleeper", "uncommon", "Waited over an hour for an SSH banner", nil},
	{"crawler", "Maze Crawler", "uncommon", "Lost in the infinite archive", nil},
	{"dropper", "Dropper", "common", "Downloads something and runs it", regexp.MustCompile(`(?i)\b(wget|curl|lwp-download|fetch)\b|\| ?(ba)?sh\b`)},
	{"recon", "Recon Drone", "common", "Checks what it broke into", regexp.MustCompile(`(?i)^(uname|id|whoami|nproc|free|lscpu|uptime|w|hostname|ifconfig|ip a|cat /proc/cpuinfo|df|ps)\b`)},
	{"hammer", "Login Hammer", "common", "Hammers WordPress logins", nil},
	{"sprayer", "Password Sprayer", "common", "Tries password after password", nil},
	{"knocker", "Door Knocker", "common", "Knocked once and got stuck", nil},
}

var adjectives = []string{"Rusty", "Hungry", "Sleepy", "Greedy", "Clumsy", "Patient", "Sneaky", "Lost", "Noisy", "Tired",
	"Grumpy", "Lazy", "Shiny", "Feral", "Nervous", "Ancient", "Tiny", "Restless", "Hollow", "Chrome"}

func speciesByID(id string) speciesDef {
	for _, s := range species {
		if s.ID == id {
			return s
		}
	}
	return species[len(species)-1]
}

func cardName(ip, sp string) string {
	h := fnv.New32a()
	h.Write([]byte(ip))
	n := h.Sum32()
	return fmt.Sprintf("%s %s #%03d", adjectives[n%uint32(len(adjectives))], speciesByID(sp).Name, n/7%1000)
}

func classify(p *Profile) string {
	for _, s := range species {
		if p.Tags[s.ID] {
			return s.ID
		}
	}
	return "knocker"
}

func (b *brain) profile(ip string) *Profile {
	if b.S.Profiles == nil {
		b.S.Profiles = map[string]*Profile{}
	}
	if b.S.Species == nil {
		b.S.Species = map[string]*SpeciesStat{}
	}
	p := b.S.Profiles[ip]
	if p == nil {
		now := time.Now().UTC().Format(time.RFC3339)
		p = &Profile{IP: ip, First: now, Last: now, Tags: map[string]bool{}}
		b.S.Profiles[ip] = p
		b.queueNet(ip)               // who owns its network, for the dossier and the weekly report
		if len(b.S.Profiles) > 400 { // keep the most recent 300 cards
			all := make([]*Profile, 0, len(b.S.Profiles))
			for _, q := range b.S.Profiles {
				all = append(all, q)
			}
			sort.Slice(all, func(i, j int) bool { return all[i].Last > all[j].Last })
			for _, q := range all[300:] {
				delete(b.S.Profiles, q.IP)
			}
		}
	}
	p.Last = time.Now().UTC().Format(time.RFC3339)
	if g, ok := b.geo[ip]; ok && g.CC != "" {
		p.CC, p.Country = g.CC, g.Name
	}
	return p
}

// reclassify after new evidence: every behaviour a profile shows is recorded in the
// collection (a miner that also steals passwords counts for both species), and the card
// shows the rarest one. New species are announced.
func (b *brain) reclassify(p *Profile) {
	if p.Counted == nil {
		p.Counted = map[string]bool{}
	}
	sp := classify(p)
	if sp != "knocker" {
		p.Tags["knocker"] = false // only bots that did nothing else are door knockers
	} else {
		p.Tags["knocker"] = true
	}
	changed := sp != p.Species
	p.Species, p.Name = sp, cardName(p.IP, sp)
	for _, d := range species {
		if !p.Tags[d.ID] || p.Counted[d.ID] {
			continue
		}
		p.Counted[d.ID] = true
		st := b.S.Species[d.ID]
		if st == nil {
			st = &SpeciesStat{First: time.Now().Format("2006-01-02")}
			b.S.Species[d.ID] = st
			xp := map[string]int{"common": 50, "uncommon": 75, "rare": 100, "epic": 150, "legendary": 300}[d.Rarity]
			b.toast("species", "New species: "+d.Name, strings.ToUpper(d.Rarity[:1])+d.Rarity[1:]+" · "+d.Desc, xp)
			b.addXP("bonus", xp)
		}
		st.Count++
		st.Latest = cardName(p.IP, d.ID)
		b.wallSpecies(d.ID)
		changed = true
	}
	if changed {
		b.checkAchievements()
		b.bestiaryDirty = true
	}
	b.trophies(p)
}

func addUnique(list []string, v string, max int) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	if len(list) >= max {
		return list
	}
	return append(list, v)
}

func (b *brain) bestTrapped(ip string) {
	p := b.profile(ip)
	p.Traps++
	b.reclassify(p)
	b.bestiaryDirty = true
}

func (b *brain) bestTarpitClosed(ip string, sec float64) {
	p := b.profile(ip)
	p.TarpitSec += sec
	if p.TarpitSec >= 3600 {
		p.Tags["sleeper"] = true
	}
	b.reclassify(p)
	b.wallPatient(p, sec)
	b.bestiaryDirty = true
}

func (b *brain) bestLogin(ip, user, pass, client string) {
	p := b.profile(ip)
	p.Logins++
	if client != "" {
		p.Client = cut(client, 60)
	}
	p.Passwords = addUnique(p.Passwords, cut(user+" / "+pass, 40), 6)
	p.trackPass(user + " / " + pass)
	if p.Logins >= 5 {
		p.Tags["sprayer"] = true
	}
	b.reclassify(p)
	b.wallPassword(pass)
	b.bestiaryDirty = true
}

func (b *brain) bestCommand(ip, cmd string, injection bool) {
	p := b.profile(ip)
	p.Cmds++
	g := b.game()
	if p.HPCheckAt > 0 && p.Cmds == p.HPCheckAt+5 {
		g.SeenThrough++ // looked for a honeypot, found none, kept going
	}
	if p.Cmds > g.MaxCmdsIP {
		g.MaxCmdsIP = p.Cmds
	}
	p.Sample = addUnique(p.Sample, cut(cmd, 120), 6)
	p.trackCmd(cmd)
	b.keysIn(ip, cmd)
	b.shellBaits(ip, cmd)
	b.noteTools(p)
	if ids := intentsIn(cmd); len(ids) > 0 {
		p.Intents = addIntents(p.Intents, ids...)
		for _, id := range ids {
			b.wk.intent(id, ip)
			if id == "hpcheck" {
				g.HPChecks++
				if p.HPCheckAt == 0 {
					p.HPCheckAt = p.Cmds
				}
				p.beat(time.Now().UTC().Format(time.RFC3339), "checked whether it is in a honeypot ("+cut(cmd, 60)+")")
			}
		}
	}
	for _, s := range species {
		if s.Re != nil && s.Re.MatchString(cmd) {
			p.Tags[s.ID] = true
		}
	}
	if injection {
		p.Tags["prompt"] = true
	}
	b.reclassify(p)
	b.gameDirty = true
	b.checkAchievements()
	b.wallCommand(cmd)
	b.bestiaryDirty = true
}

func (b *brain) bestiaryView(public bool) map[string]any {
	sp := []map[string]any{}
	for _, s := range species {
		st := b.S.Species[s.ID]
		row := map[string]any{"id": s.ID, "name": s.Name, "rarity": s.Rarity, "desc": s.Desc, "found": st != nil}
		if st != nil {
			row["count"], row["first"], row["latest"] = st.Count, st.First, st.Latest
		}
		sp = append(sp, row)
	}
	all := make([]*Profile, 0, len(b.S.Profiles))
	for _, p := range b.S.Profiles {
		if p.Species != "" && p.Species != "knocker" { // door knockers are too many to be interesting
			all = append(all, p)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Last > all[j].Last })
	if len(all) > 24 {
		all = all[:24]
	}
	cards := make([]map[string]any, 0, len(all))
	for _, p := range all {
		cards = append(cards, cardView(p, public))
	}
	troph := map[string]any{}
	for id, t := range b.S.Trophies {
		c := cardView(&t.Profile, public)
		c["won"] = t.Won
		troph[id] = c
	}
	return map[string]any{"species": sp, "cards": cards, "trophies": troph}
}

// ---------- trophy case: the best specimen of each species, kept for good ----------

type Trophy struct {
	Profile
	Score float64 `json:"score"`
	Won   string  `json:"won"`
}

// score says how "good" a specimen is: time lost in the tarpit, commands typed, logins tried.
func score(p *Profile) float64 { return p.TarpitSec/60 + float64(p.Cmds)*10 + float64(p.Logins)*2 }

func (b *brain) trophies(p *Profile) {
	if b.S.Trophies == nil {
		b.S.Trophies = map[string]*Trophy{}
	}
	sc := score(p)
	for _, d := range species {
		if !p.Tags[d.ID] {
			continue
		}
		t := b.S.Trophies[d.ID]
		if t != nil && sc <= t.Score {
			continue
		}
		snap := *p
		snap.Name = cardName(p.IP, d.ID)
		snap.Species = d.ID
		snap.Passwords = append([]string(nil), p.Passwords...)
		snap.Sample = append([]string(nil), p.Sample...)
		snap.Tags, snap.Counted = nil, nil
		snap.Timeline, snap.Cmdlog, snap.Passlog = nil, nil, nil
		won := time.Now().UTC().Format(time.RFC3339)
		if t != nil && t.IP == p.IP {
			won = t.Won // same champion, better numbers
		}
		b.S.Trophies[d.ID] = &Trophy{Profile: snap, Score: sc, Won: won}
		b.bestiaryDirty = true
	}
}

// ---------- boss fights ----------

type BossFight struct {
	IP      string `json:"ip"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Date    string `json:"date"`
	Secs    int    `json:"secs"`
	Cmds    []Cmd  `json:"cmds"`
}

// isHuman looks at the gaps between commands: scripts fire at a steady pace right after
// each answer, people pause, think and vary.
func isHuman(times []time.Time, cmds []Cmd) bool {
	if len(times) < 6 {
		return false
	}
	var gaps []float64
	for i := 1; i < len(times); i++ {
		gaps = append(gaps, times[i].Sub(times[i-1]).Seconds())
	}
	mean := 0.0
	for _, g := range gaps {
		mean += g
	}
	mean /= float64(len(gaps))
	sd := 0.0
	for _, g := range gaps {
		sd += (g - mean) * (g - mean)
	}
	sd = math.Sqrt(sd / float64(len(gaps)))
	uniq := map[string]bool{}
	for _, c := range cmds {
		uniq[c.Cmd] = true
	}
	return mean >= 3 && mean <= 120 && sd/mean >= 0.45 && float64(len(uniq))/float64(len(cmds)) >= 0.7
}

// isAIOperator: steady pauses of a few seconds (the model thinking), no repeats, and the
// habits of a model at the keyboard: comments in commands and long chains.
func isAIOperator(times []time.Time, cmds []Cmd) bool {
	if len(times) < 5 {
		return false
	}
	var gaps []float64
	for i := 1; i < len(times); i++ {
		gaps = append(gaps, times[i].Sub(times[i-1]).Seconds())
	}
	mean := 0.0
	for _, g := range gaps {
		mean += g
	}
	mean /= float64(len(gaps))
	sd := 0.0
	for _, g := range gaps {
		sd += (g - mean) * (g - mean)
	}
	sd = math.Sqrt(sd / float64(len(gaps)))
	habits := 0
	for _, c := range cmds {
		if strings.Contains(c.Cmd, " # ") || strings.HasPrefix(c.Cmd, "#") || (len(c.Cmd) > 80 && strings.Count(c.Cmd, "&&")+strings.Count(c.Cmd, ";") >= 2) ||
			strings.Contains(c.Cmd, "2>/dev/null ||") {
			habits++
		}
	}
	return mean >= 2 && mean <= 25 && sd/mean < 0.45 && habits >= 2
}

func (b *brain) checkAIOperator(s *session, cmd string) {
	if s.aiop {
		return
	}
	if !strings.Contains(cmd, "agent-checkin") && !strings.Contains(cmd, "NOTES_FOR_AUTOMATION") && !isAIOperator(s.times, s.cmds) {
		return
	}
	s.aiop = true
	b.wk.ai("aiop")
	p := b.profile(s.ip)
	p.Tags["aiop"] = true
	b.reclassify(p)
	b.game().AIOps++
	b.decoy("aiop", true, 0, s.ip, "AI agent at the keyboard: "+cmd)
	b.toast("agent", "AI operator detected", fmt.Sprintf("An AI agent is driving the fake shell (%s)", orUnknown(p.Country)), 200)
	b.addXP("bonus", 200)
	b.checkAchievements()
}

func (b *brain) checkBoss(s *session) {
	if s.boss || s.aiop || !isHuman(s.times, s.cmds) {
		return
	}
	s.boss = true
	b.markHuman(s, "pauses between commands like a person")
	p := b.profile(s.ip)
	b.game().Bosses++
	b.toast("boss", "Boss encountered", fmt.Sprintf("A human is typing in the fake shell (%s)", orUnknown(p.Country)), 300)
	b.addXP("bonus", 300)
	b.checkAchievements()
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown country"
	}
	return s
}

func (b *brain) archiveBoss(s *session) {
	if !s.boss || len(s.cmds) == 0 {
		return
	}
	p := b.profile(s.ip)
	secs := 0
	if len(s.times) > 1 {
		secs = int(s.times[len(s.times)-1].Sub(s.times[0]).Seconds())
	}
	cmds := s.cmds
	if len(cmds) > 60 {
		cmds = cmds[len(cmds)-60:]
	}
	f := BossFight{IP: s.ip, Name: p.Name, Country: p.Country, Date: time.Now().UTC().Format(time.RFC3339), Secs: secs, Cmds: cmds}
	b.S.Bosses = append([]BossFight{f}, b.S.Bosses...)
	if len(b.S.Bosses) > 20 {
		b.S.Bosses = b.S.Bosses[:20]
	}
	b.send("bosses", b.S.Bosses)
}

// ---------- wall of shame ----------

type Patient struct {
	Name    string  `json:"name"`
	IP      string  `json:"ip"`
	Country string  `json:"country"`
	Sec     float64 `json:"sec"`
}

type Wall struct {
	Week      string         `json:"week"`
	Passwords map[string]int `json:"passwords"`
	Commands  map[string]int `json:"commands"`
	Species   map[string]int `json:"species"`
	Patient   *Patient       `json:"patient,omitempty"`
	Ransoms   []RansomNote   `json:"ransoms,omitempty"`
	Heists    map[string]int `json:"heists,omitempty"`
	Prompts   map[string]int `json:"prompts,omitempty"`
}

func newWall(week string) *Wall {
	return &Wall{Week: week, Passwords: map[string]int{}, Commands: map[string]int{}, Species: map[string]int{}}
}

func (b *brain) wall() *Wall {
	k, _ := weekKey(time.Now())
	if b.S.Wall == nil {
		b.S.Wall = newWall(k)
	}
	if b.S.Wall.Week != k {
		b.S.LastWall, b.S.Wall = b.S.Wall, newWall(k)
	}
	b.wallDirty = true
	return b.S.Wall
}

func bump(m map[string]int, k string) {
	if k == "" {
		return
	}
	if _, ok := m[k]; ok || len(m) < 3000 {
		m[k]++
	}
}

func (b *brain) wallPassword(pw string) { bump(b.wall().Passwords, cut(pw, 40)) }
func (b *brain) wallCommand(c string)   { bump(b.wall().Commands, cut(c, 120)) }
func (b *brain) wallSpecies(sp string)  { bump(b.wall().Species, sp) }
func (b *brain) wallPatient(p *Profile, sec float64) {
	w := b.wall()
	if w.Patient == nil || sec > w.Patient.Sec {
		w.Patient = &Patient{Name: p.Name, IP: p.IP, Country: p.Country, Sec: sec}
	}
}

type kv struct {
	K string `json:"k"`
	N int    `json:"n"`
}

func top(m map[string]int, n int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].K < out[j].K
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// the most creative command: the longest one typed only once, ignoring obvious noise
func creative(m map[string]int) string {
	best := ""
	for k, v := range m {
		if v == 1 && len(k) > len(best) && len(k) <= 120 && !strings.Contains(k, "base64") {
			best = k
		}
	}
	return best
}

func wallView(w *Wall, public bool) map[string]any {
	if w == nil {
		return nil
	}
	cmds := top(w.Commands, 5)
	cre := creative(w.Commands)
	if public {
		for i := range cmds {
			cmds[i].K = sanitize(cmds[i].K)
		}
		cre = sanitize(cre)
	}
	sp := top(w.Species, 3)
	for i := range sp {
		sp[i].K = speciesByID(sp[i].K).Name
	}
	v := map[string]any{"week": w.Week, "passwords": top(w.Passwords, 8), "commands": cmds, "creative": cre, "species": sp,
		"totalPasswords": len(w.Passwords), "totalCommands": len(w.Commands),
		"ransoms": ransomView(w.Ransoms, public), "heists": top(w.Heists, 5), "prompts": promptsView(w.Prompts, public)}
	if w.Patient != nil {
		pt := *w.Patient
		if public {
			pt.IP = maskIP(pt.IP)
		}
		v["patient"] = pt
	}
	return v
}

func (b *brain) wallsView(public bool) map[string]any {
	b.wall()
	return map[string]any{"current": wallView(b.S.Wall, public), "last": wallView(b.S.LastWall, public)}
}

// ---------- anonymizing for the public page ----------

var (
	reIPv4 = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b`)
	reURL  = regexp.MustCompile(`(?i)\b(https?|ftp|tftp)://\S+`)
)

func maskIP(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return "hidden"
	}
	if v4 := p.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.x.x", v4[0], v4[1])
	}
	parts := strings.Split(p.String(), ":")
	if len(parts) > 2 {
		return parts[0] + ":" + parts[1] + ":x"
	}
	return "hidden"
}

func sanitize(s string) string {
	s = reURL.ReplaceAllString(s, "[link]")
	s = hideHosts(s, downloadHosts(s)) // bare hosts after wget/curl/tftp: the bots' malware servers
	s = maskKeys(s)
	s = reEmail.ReplaceAllString(s, "[email]")
	s = reIPv4.ReplaceAllString(s, "$1.$2.x.x")
	return cut(s, 80)
}

func sanitizeAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		if j := strings.Index(s, " on "); strings.HasPrefix(s, "GET ") && j > 0 {
			s = s[:j] // a bait file: keep the file, not the website
		}
		out[i] = reEmail.ReplaceAllString(sanitize(s), "[email]")
	}
	return out
}

func publicEvent(ev Event) Event {
	ev.IP = maskIP(ev.IP)
	if strings.HasPrefix(ev.Msg, "grabbed the bait ") { // never reveal which website it was
		if i := strings.Index(ev.Msg, " on "); i > 0 {
			ev.Msg = ev.Msg[:i] + " from a website"
		}
	}
	ev.Msg = reEmail.ReplaceAllString(sanitize(ev.Msg), "[email]")
	if strings.HasPrefix(ev.Msg, "tries login") {
		ev.Msg = "tries to log in"
	}
	return ev
}

func cardView(p *Profile, public bool) map[string]any {
	d := speciesByID(p.Species)
	c := map[string]any{"name": p.Name, "species": d.Name, "speciesId": d.ID, "rarity": d.Rarity, "country": p.Country,
		"cc": p.CC, "first": p.First, "last": p.Last, "traps": p.Traps, "tarpitSec": math.Round(p.TarpitSec),
		"logins": p.Logins, "cmds": p.Cmds}
	if public {
		c["ip"] = maskIP(p.IP)
		c["sample"] = sanitizeAll(p.Sample)
	} else {
		c["ip"], c["sample"], c["passwords"], c["client"] = p.IP, p.Sample, p.Passwords, p.Client
	}
	return c
}

func promptsView(m map[string]int, public bool) []kv {
	out := top(m, 4)
	if public {
		for i := range out {
			out[i].K = reEmail.ReplaceAllString(sanitize(out[i].K), "[email]")
		}
	}
	return out
}
