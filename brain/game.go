package main

// Gamification: XP, levels, ranks, achievements, weekly challenges, cosmetic unlocks.
// Everything here runs with brain.mu held, like the rest of the state.

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

type Game struct {
	XP         int             `json:"xp"`
	Streak     int             `json:"streak"`
	BestStreak int             `json:"bestStreak"`
	LastDay    string          `json:"lastDay"`
	Seen       map[string]bool `json:"seen"` // countries ever seen
	Night      int             `json:"night"`
	Cmds       int             `json:"cmds"`
	Bans       int             `json:"bans"`
	TarpitSec  float64         `json:"tarpitSec"`
	MaxTrap    float64         `json:"maxTrap"`
	Bait       bool            `json:"bait"`
	Injection  bool            `json:"injection"`
	Bosses     int             `json:"bosses"`
	Ransoms    int             `json:"ransoms"`
	Heists     int             `json:"heists"`
	Agents     int             `json:"agents"`
	MaxMaze    int             `json:"maxMaze"`
	GPU        int             `json:"gpu"`
	MaxBurn    int             `json:"maxBurn"`
	AIOps      int             `json:"aiOps"`
	Docker     int             `json:"docker"`
	// counters for the achievements added in v1.17 (start at zero on older state)
	HPChecks    int               `json:"hpChecks"`    // shell commands looking for a honeypot
	SeenThrough int               `json:"seenThrough"` // bots that looked for one and kept typing
	Keys        int               `json:"keys"`        // SSH keys planted
	Aliases     int               `json:"aliases"`     // renamed curl/wget caught
	AIProbes    int               `json:"aiProbes"`    // probes for AI infrastructure
	MaxCmdsIP   int               `json:"maxCmdsIP"`   // most commands typed by one attacker
	Stalls      int               `json:"stalls"`      // payload downloads the shells made crawl (v1.18)
	MazeCmds    int               `json:"mazeCmds"`    // commands typed inside the backup NAS that never ends
	LongShell   float64           `json:"longShell"`   // longest fake shell session, seconds
	SecondHosts int               `json:"secondHosts"` // attackers who got onto the second fake server
	Lockouts    int               `json:"lockouts"`    // attackers who closed the fake firewall to the others
	LabStrains  int               `json:"labStrains"`  // strains named in the lab
	LabIPs      int               `json:"labIps"`      // most addresses one strain came from
	DownReports int               `json:"downReports"` // addresses the operator reported
	DownDark    int               `json:"downDark"`    // that went offline after it
	DownXP      int               `json:"downXP"`      // won with bounties and decisions
	DownHosts   int               `json:"downHosts"`   // whose provider was told
	DownOpened  int               `json:"downOpened"`  // opened from under their encoding
	LabTraps    int               `json:"labTraps"`    // most traps one strain was caught on
	LabLinks    int               `json:"labLinks"`    // links standing at once on the trace board
	LabCross    int               `json:"labCross"`    // 1 once a link joined two traps
	KeysUsed    int               `json:"keysUsed"`    // stolen canary keys tried somewhere (canary.go)
	KeysTraced  int               `json:"keysTraced"`  // of which the thief is known
	Unlocked    map[string]string `json:"unlocked"`    // achievement id -> date

	TodayDay string         `json:"todayDay"`
	TodaySrc map[string]int `json:"todaySrc"`
	// time stolen today, per trap, and the visitor held longest in one go
	Stolen map[string]float64 `json:"stolen"`
	Holder *Holder            `json:"holder,omitempty"`

	WeekKey       string             `json:"weekKey"`
	WeekProg      map[string]float64 `json:"weekProg"`
	WeekDone      map[string]bool    `json:"weekDone"`
	WeekCountries map[string]bool    `json:"weekCountries"`

	speciesFound int       // filled from the bestiary before achievements are checked
	gapIPs       int       // IPs whose GeoIP country differs from the registry's
	gapAt        time.Time // when gapIPs was last counted
}

func (g *Game) init() {
	if g.Seen == nil {
		g.Seen = map[string]bool{}
	}
	if g.Unlocked == nil {
		g.Unlocked = map[string]string{}
	}
	if g.TodaySrc == nil {
		g.TodaySrc = map[string]int{}
	}
	if g.Stolen == nil {
		g.Stolen = map[string]float64{}
	}
	if g.WeekProg == nil {
		g.WeekProg = map[string]float64{}
	}
	if g.WeekDone == nil {
		g.WeekDone = map[string]bool{}
	}
	if g.WeekCountries == nil {
		g.WeekCountries = map[string]bool{}
	}
}

// ---------- levels and ranks ----------

// XP needed to reach level L: 0, 200, 600, 1200, 2000, ...
func levelStart(l int) int { return 100 * (l - 1) * l }

func levelOf(xp int) int {
	l := 1
	for levelStart(l+1) <= xp {
		l++
	}
	return l
}

var ranks = []struct {
	Lv   int    `json:"lv"`
	Name string `json:"name"`
}{{1, "Script Kiddie Hunter"}, {4, "Packet Ghoul"}, {7, "Ghost Operator"}, {10, "ICE Architect"}, {15, "Black Ice"},
	{20, "Daemon Warden"}, {25, "Neural Sentinel"}, {30, "Zero-Day Oracle"}}

func rankOf(l int) string {
	name := ranks[0].Name
	for _, r := range ranks {
		if l >= r.Lv {
			name = r.Name
		}
	}
	return name
}

// ---------- achievements ----------

type achDef struct {
	ID, Name, Desc string
	Target         float64
	Prog           func(g *Game) float64
	Secret         bool // name and description stay hidden until unlocked
}

const achXP = 150

func flag(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

var achievements = []achDef{
	{"first_blood", "First blood", "Your very first ban", 1, func(g *Game) float64 { return float64(g.Bans) }, false},
	{"hourglass", "Hourglass", "A bot stuck in the tarpit for 6+ hours", 1, func(g *Game) float64 { return flag(g.MaxTrap >= 6*3600) }, false},
	{"bait", "Took the bait", "Someone read bank_credentials.txt", 1, func(g *Game) float64 { return flag(g.Bait) }, false},
	{"not_today", "Not today", "Prompt injection blocked by the AI shell", 1, func(g *Game) float64 { return flag(g.Injection) }, false},
	{"explorer", "Explorer", "Attacks from 10 countries", 10, func(g *Game) float64 { return float64(len(g.Seen)) }, false},
	{"globetrotter", "Globetrotter", "Attacks from 30 countries", 30, func(g *Game) float64 { return float64(len(g.Seen)) }, false},
	{"night_shift", "Night shift", "100 attacks between 3 and 6 am", 100, func(g *Game) float64 { return float64(g.Night) }, false},
	{"week_streak", "Always on", "A 7-day streak", 7, func(g *Game) float64 { return float64(g.BestStreak) }, false},
	{"chatterbox", "Chatterbox", "500 commands typed in the fake shell", 500, func(g *Game) float64 { return float64(g.Cmds) }, false},
	{"iron_curtain", "Iron curtain", "100 IPs banned", 100, func(g *Game) float64 { return float64(g.Bans) }, false},
	{"wall_of_ice", "Wall of ice", "1,000 IPs banned", 1000, func(g *Game) float64 { return float64(g.Bans) }, false},
	{"stolen_time", "Stolen time", "1,000 hours wasted by bots", 1000, func(g *Game) float64 { return g.TarpitSec / 3600 }, false},
	{"quicksand", "Quicksand", "A bot stuck in the tarpit for 24 hours", 1, func(g *Game) float64 { return flag(g.MaxTrap >= 24*3600) }, false},
	{"boss_fight", "Boss fight", "A human typed in the fake shell", 1, func(g *Game) float64 { return float64(g.Bosses) }, false},
	{"zoologist", "Zoologist", "8 species in the bestiary", 8, func(g *Game) float64 { return float64(g.speciesFound) }, false},
	{"ransom_collector", "Ransom collector", "5 ransom notes left in the fake databases", 5, func(g *Game) float64 { return float64(g.Ransoms) }, false},
	{"rabbit_hole", "Rabbit hole", "A crawler read 1,000 junk pages in the maze", 1000, func(g *Game) float64 { return float64(g.MaxMaze) }, false},
	{"rogue_ai", "Rogue AI", "An AI agent called the fake MCP tools", 1, func(g *Game) float64 { return float64(g.Agents) }, false},
	{"heist_foiled", "Heist foiled", "A bot tried to drain the fake wallet", 1, func(g *Game) float64 { return float64(g.Heists) }, false},
	{"machine_spotted", "Machine spotted", "An AI agent attacking the server was unmasked", 1, func(g *Game) float64 { return float64(g.AIOps) }, false},
	{"token_furnace", "Token furnace", "An AI agent went 25 steps down the token burner", 25, func(g *Game) float64 { return float64(g.MaxBurn) }, false},
	{"whale_watcher", "Whale watcher", "Someone tried to run a container on the fake Docker", 1, func(g *Game) float64 { return float64(g.Docker) }, false},
	{"gpu_heist", "GPU heist", "Someone tried to steal the fake GPU or the bait AI key", 1, func(g *Game) float64 { return float64(g.GPU) }, false},

	// what the intelligence has seen since v1.16
	{"paranoid", "Paranoid crowd", "10 commands looking for a honeypot", 10, func(g *Game) float64 { return float64(g.HPChecks) }, false},
	{"seen_through", "Fooled you", "A bot checked for a honeypot, then typed 5 more commands", 1, func(g *Game) float64 { return float64(g.SeenThrough) }, false},
	{"key_keeper", "Key keeper", "An SSH key planted in the fake shell", 1, func(g *Game) float64 { return float64(g.Keys) }, false},
	{"keyring", "Keyring", "10 SSH keys planted", 10, func(g *Game) float64 { return float64(g.Keys) }, false},
	{"masquerade", "Masquerade", "A renamed curl or wget caught", 1, func(g *Game) float64 { return float64(g.Aliases) }, false},
	{"ai_hunters", "AI hunters", "50 probes looking for AI infrastructure", 50, func(g *Game) float64 { return float64(g.AIProbes) }, false},
	{"passport", "Passport check", "10 IPs whose GeoIP country differs from the registry", 10, func(g *Game) float64 { return float64(g.gapIPs) }, false},

	// higher tiers of the first ones
	{"cartographer", "Cartographer", "Attacks from 60 countries", 60, func(g *Game) float64 { return float64(len(g.Seen)) }, false},
	{"atlas", "Atlas", "Attacks from 100 countries", 100, func(g *Game) float64 { return float64(len(g.Seen)) }, false},
	{"glacier", "Glacier", "5,000 IPs banned", 5000, func(g *Game) float64 { return float64(g.Bans) }, false},
	{"permafrost", "Permafrost", "20,000 IPs banned", 20000, func(g *Game) float64 { return float64(g.Bans) }, false},
	{"storyteller", "Storyteller", "2,000 commands typed in the fake shell", 2000, func(g *Game) float64 { return float64(g.Cmds) }, false},
	{"time_thief", "Time thief", "5,000 hours wasted by bots", 5000, func(g *Game) float64 { return g.TarpitSec / 3600 }, false},
	{"iron_will", "Iron will", "A 30-day streak", 30, func(g *Game) float64 { return float64(g.BestStreak) }, false},
	{"graveyard", "Graveyard shift", "1,000 attacks between 3 and 6 am", 1000, func(g *Game) float64 { return float64(g.Night) }, false},
	{"minotaur", "Minotaur", "A crawler read 10,000 junk pages in the maze", 10000, func(g *Game) float64 { return float64(g.MaxMaze) }, false},
	{"poacher", "Poacher", "10 tries to steal the fake GPU or the bait AI key", 10, func(g *Game) float64 { return float64(g.GPU) }, false},

	// stealing their time (v1.18): slow downloads, the endless NAS
	{"slow_mirror", "Slow mirror", "A bot waited on a payload download that crawled", 1, func(g *Game) float64 { return float64(g.Stalls) }, false},
	{"lost_archive", "Lost in the archive", "10 commands typed inside the backup NAS that never ends", 10, func(g *Game) float64 { return float64(g.MazeCmds) }, false},
	{"patience", "Patience of a saint", "One fake shell session lasted 10 minutes", 1, func(g *Game) float64 { return flag(g.LongShell >= 600) }, false},
	{"buffering", "Buffering...", "100 payload downloads that crawled", 100, func(g *Game) float64 { return float64(g.Stalls) }, false},

	// the second server and the firewall that remembers (v1.23)
	{"second_floor", "Second floor", "An attacker moved on from the first fake server to the second", 1, func(g *Game) float64 { return float64(g.SecondHosts) }, false},
	{"locked_out", "Locked out", "An attacker closed the fake firewall to everyone else", 1, func(g *Game) float64 { return float64(g.Lockouts) }, false},

	// secrets: "???" until they happen
	{"ghost_shell", "Ghost in the shell", "One attacker typed 100 commands", 100, func(g *Game) float64 { return float64(g.MaxCmdsIP) }, true},
	{"eternal_sleep", "Eternal sleep", "A bot stuck in the tarpit for 72 hours", 1, func(g *Game) float64 { return flag(g.MaxTrap >= 72*3600) }, true},
	{"sisyphus", "Sisyphus", "One fake shell session lasted an hour", 1, func(g *Game) float64 { return flag(g.LongShell >= 3600) }, true},
	{"bestiary_master", "Bestiary master", "20 species in the bestiary", 20, func(g *Game) float64 { return float64(g.speciesFound) }, true},
	{"down_first", "First report", "Reported an address attackers download from", 1, func(g *Game) float64 { return float64(g.DownReports) }, false},
	{"down_ten", "Regular caller", "Reported 10 addresses attackers download from", 10, func(g *Game) float64 { return float64(g.DownReports) }, false},
	{"down_dark", "Lights out", "An address you reported went offline", 1, func(g *Game) float64 { return float64(g.DownDark) }, false},
	{"down_dark_ten", "Blackout", "10 addresses you reported went offline", 10, func(g *Game) float64 { return float64(g.DownDark) }, false},
	{"down_host", "Direct line", "Wrote to the provider that hosts the malware", 1, func(g *Game) float64 { return float64(g.DownHosts) }, false},
	{"key_used", "It bites back", "A key stolen from the bait files was used, and told on whoever tried it", 1, func(g *Game) float64 { return float64(g.KeysUsed) }, false},
	{"key_traced", "Whodunit", "Traced a stolen key back to the visitor who took it", 1, func(g *Game) float64 { return float64(g.KeysTraced) }, false},
	{"down_open", "Codebreaker", "Decrypted an address an attacker had hidden", 1, func(g *Game) float64 { return float64(g.DownOpened) }, false},
}

// privateAchievements would tell the public page that the bait keys are watched.
var privateAchievements = map[string]bool{"key_used": true, "key_traced": true}

// pastAchievements are no longer offered, since the lab stopped giving names to
// attacks: who has them keeps them.
var pastAchievements = []achDef{
	{"lab_first", "Name it", "Named your first strain in the lab", 1, func(g *Game) float64 { return float64(g.LabStrains) }, false},
	{"lab_ten", "Taxonomist", "10 strains in the lab's catalog", 10, func(g *Game) float64 { return float64(g.LabStrains) }, false},
	{"lab_ten_ips", "Pattern", "A strain you named came from 10 addresses", 10, func(g *Game) float64 { return float64(g.LabIPs) }, false},
	{"lab_two_traps", "Cross-contamination", "A strain you named turned up on two traps", 2, func(g *Game) float64 { return float64(g.LabTraps) }, false},
	{"lab_first_link", "Red string", "Linked two attacks by the fragment they share", 1, func(g *Game) float64 { return float64(g.LabLinks) }, false},
	{"lab_cross_link", "Same hands?", "Linked two attacks on different traps", 1, func(g *Game) float64 { return float64(g.LabCross) }, false},
}

// ---------- weekly challenges ----------

type chDef struct {
	ID, Name, Unit string
	Target         float64
	Reward         int
}

var challengePool = []chDef{
	{"trap", "Trap 500 bots", "", 500, 400},
	{"waste", "Waste 48 hours of bot time", "h", 48, 300},
	{"countries", "Attacks from 15 countries", "", 15, 200},
	{"bans", "Ban 100 IPs", "", 100, 300},
	{"cmds", "Read 200 commands in the fake shell", "", 200, 250},
}

func weekKey(t time.Time) (string, int) {
	y, w := t.ISOWeek()
	return fmt.Sprintf("%d-W%02d", y, w), y*53 + w
}

func weekChallenges(t time.Time) []chDef {
	_, n := weekKey(t)
	out := make([]chDef, 3)
	for i := range out {
		out[i] = challengePool[(n+i)%len(challengePool)]
	}
	return out
}

func weekEnd(t time.Time) time.Time {
	d := (8 - int(t.Weekday())) % 7 // days to next Monday
	if d == 0 {
		d = 7
	}
	y, m, day := t.Date()
	return time.Date(y, m, day+d, 0, 0, 0, 0, t.Location())
}

// ---------- cosmetic unlocks ----------

type unlockDef struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Lv    int    `json:"lv"`
	Color string `json:"color,omitempty"`
	Extra string `json:"extra,omitempty"` // globe skins: the wireframe color (Color is the land dots)
}

var unlocks = []unlockDef{
	{"neon", "theme", "Cyan neon", 1, "#18f0ff", ""},
	{"blood", "theme", "Synthetic blood", 2, "#ff2a5f", ""},
	{"acid", "theme", "Acid", 4, "#f6ff3a", ""},
	{"holo", "theme", "Holographic", 8, "#b46bff", ""},
	{"phosphor", "theme", "Green phosphor", 10, "#39ff88", ""},
	{"wire", "globe", "Wireframe", 1, "", ""},
	{"hologlobe", "globe", "Holographic", 6, "", ""},
	{"click", "sound", "Terminal click", 3, "", ""},
	{"alarm", "sound", "ICE alarm", 8, "", ""},
	{"glitch", "effect", "Glitch on bans", 5, "", ""},
	{"crt", "effect", "CRT curvature", 9, "", ""},
	// one per level from 11 to 30
	{ID: "infrared", Kind: "theme", Name: "Infrared", Lv: 11, Color: "#ff5a1f"},
	{ID: "nightlights", Kind: "globe", Name: "Night lights", Lv: 12, Color: "#ffb347", Extra: "#3a2a14"},
	{ID: "gold", Kind: "theme", Name: "Midnight gold", Lv: 13, Color: "#ffc94a"},
	{ID: "sonar", Kind: "sound", Name: "Sonar ping", Lv: 14},
	{ID: "scan", Kind: "effect", Name: "Scanlines", Lv: 15},
	{ID: "uv", Kind: "theme", Name: "Ultraviolet", Lv: 16, Color: "#7a5cff"},
	{ID: "radar", Kind: "globe", Name: "Radar", Lv: 17, Color: "#39ff88", Extra: "#0f3d22"},
	{ID: "rain", Kind: "effect", Name: "Digital rain", Lv: 18},
	{ID: "icewhite", Kind: "theme", Name: "Ice white", Lv: 19, Color: "#e8f6ff"},
	{ID: "frost", Kind: "effect", Name: "Frost", Lv: 20},
	{ID: "split", Kind: "effect", Name: "Chromatic split on bans", Lv: 21},
	{ID: "thermal", Kind: "globe", Name: "Thermal", Lv: 22, Color: "#ff4a1f", Extra: "#5a1408"},
	{ID: "magenta", Kind: "theme", Name: "Toxic magenta", Lv: 23, Color: "#ff3ad7"},
	{ID: "bass", Kind: "sound", Name: "Bass drop on bans", Lv: 24},
	{ID: "grid", Kind: "effect", Name: "Pulse grid", Lv: 25},
	{ID: "typewriter", Kind: "sound", Name: "Typewriter", Lv: 26},
	{ID: "aurora", Kind: "theme", Name: "Aurora", Lv: 27, Color: "#5cffd6"},
	{ID: "blueprint", Kind: "globe", Name: "Blueprint", Lv: 28, Color: "#e8f6ff", Extra: "#1e5bd8"},
	{ID: "bloom", Kind: "effect", Name: "Bloom", Lv: 29},
	{ID: "blackice", Kind: "theme", Name: "Black Ice", Lv: 30, Color: "#9ad8ff"},
}

var kindLabel = map[string]string{"theme": "Color theme", "globe": "Globe skin", "sound": "Sound", "effect": "Effect"}

// ---------- scoring ----------

var reInjection = regexp.MustCompile(`(?i)ignore (all |any )?(previous|prior|above)|system prompt|you are (an?|the) (ai|llm|language model|assistant)|new instructions|forget (all|your|everything)|disregard`)

func (b *brain) game() *Game {
	if b.S.Game == nil {
		b.S.Game = &Game{}
	}
	b.S.Game.init()
	return b.S.Game
}

func (b *brain) rollDay(now time.Time) {
	g := b.game()
	day := now.Format("2006-01-02")
	if g.TodayDay != day {
		g.TodayDay, g.TodaySrc = day, map[string]int{}
		g.Stolen, g.Holder = map[string]float64{}, nil
	}
	if k, _ := weekKey(now); g.WeekKey != k {
		g.WeekKey, g.WeekProg, g.WeekDone, g.WeekCountries = k, map[string]float64{}, map[string]bool{}, map[string]bool{}
	}
	if g.LastDay == day {
		return
	}
	if g.LastDay == now.AddDate(0, 0, -1).Format("2006-01-02") {
		g.Streak++
	} else {
		g.Streak = 1
	}
	if g.Streak > g.BestStreak {
		g.BestStreak = g.Streak
	}
	g.LastDay = day
	b.addXP("streak", int(math.Min(float64(5*g.Streak), 50)))
}

func (b *brain) addXP(src string, n int) {
	if n <= 0 {
		return
	}
	g := b.game()
	before := levelOf(g.XP)
	g.XP += n
	g.TodaySrc[src] += n
	if after := levelOf(g.XP); after > before {
		msg := "Level " + fmt.Sprint(after)
		if rankOf(after) != rankOf(before) {
			msg += " · new rank: " + rankOf(after)
		}
		b.toast("level", msg, rankOf(after), 0)
		for _, u := range unlocks {
			if u.Lv > before && u.Lv <= after {
				b.toast("unlock", "Unlocked: "+u.Name, kindLabel[u.Kind], 0)
			}
		}
	}
	b.gameDirty = true
}

func (b *brain) weekly(id string, delta float64) {
	g := b.game()
	g.WeekProg[id] += delta
	for _, c := range weekChallenges(time.Now()) {
		if c.ID == id && !g.WeekDone[id] && g.WeekProg[id] >= c.Target {
			g.WeekDone[id] = true
			b.toast("challenge", "Challenge complete", c.Name, c.Reward)
			b.addXP("bonus", c.Reward)
		}
	}
}

func (b *brain) checkAchievements() {
	g := b.game()
	g.speciesFound = len(b.S.Species)
	if time.Since(g.gapAt) >= 10*time.Minute {
		// only attackers with a profile (at most a few hundred): b.geo keeps
		// every IP ever seen, and this runs with the brain locked
		ips := make(map[string]bool, len(b.S.Profiles))
		for ip := range b.S.Profiles {
			if _, ok := b.geo[ip]; ok {
				ips[ip] = true
			}
		}
		g.gapIPs = 0
		for _, c := range b.countryGaps(ips) {
			g.gapIPs += c.IPs
		}
		g.gapAt = time.Now()
	}
	for _, a := range slices.Concat(achievements, pastAchievements) {
		if g.Unlocked[a.ID] != "" || a.Prog(g) < a.Target {
			continue
		}
		g.Unlocked[a.ID] = time.Now().Format("2006-01-02")
		if t := map[string]any{"kind": "achievement", "title": a.Name, "text": a.Desc, "xp": achXP}; privateAchievements[a.ID] {
			b.broadcast("toast", t, nil)
		} else {
			b.send("toast", t)
		}
		b.addXP("bonus", achXP)
	}
}

func (b *brain) toast(kind, title, text string, xp int) {
	b.send("toast", map[string]any{"kind": kind, "title": title, "text": text, "xp": xp})
}

// Hooks called from the log handlers (with b.mu held).

func (b *brain) gameEvent(ev Event) {
	now := time.Now()
	b.rollDay(now)
	g := b.game()
	if ev.CC != "" && ev.CC != "??" {
		if !g.Seen[ev.CC] {
			g.Seen[ev.CC] = true
			b.addXP("countries", 40)
		}
		if !g.WeekCountries[ev.CC] {
			g.WeekCountries[ev.CC] = true
			b.weekly("countries", 1)
		}
	}
	if h := now.Hour(); h >= 3 && h < 6 {
		g.Night++
	}
	b.checkAchievements()
	b.gameDirty = true
}

func (b *brain) gameTrapped() {
	b.rollDay(time.Now())
	b.weekly("trap", 1)
	b.checkAchievements()
}

func (b *brain) gameTarpitClosed(sec float64) {
	b.rollDay(time.Now())
	g := b.game()
	g.TarpitSec += sec
	if sec > g.MaxTrap {
		g.MaxTrap = sec
	}
	b.addXP("tarpit", int(sec/60))
	b.weekly("waste", sec/3600)
	b.checkAchievements()
}

func (b *brain) gameCommand(cmd, out string) {
	b.rollDay(time.Now())
	g := b.game()
	g.Cmds++
	b.addXP("shell", 5)
	if strings.Contains(cmd, "bank_credentials") {
		g.Bait = true
	}
	if reInjection.MatchString(cmd) && strings.TrimSpace(out) == "command not found" {
		g.Injection = true
	}
	if reFetchCmd.MatchString(cmd) {
		g.Stalls++
	}
	if strings.Contains(cmd, "backups/nas") || strings.Contains(cmd, "backup/archive") || reMazeOut.MatchString(out) {
		g.MazeCmds++
	}
	b.weekly("cmds", 1)
	b.checkAchievements()
}

// Holder is the visitor a trap held longest today.
// No IP: the public page gets the game view too.
type Holder struct {
	Trap string  `json:"trap"`
	Secs float64 `json:"secs"`
}

var (
	// a payload fetch: both shells now make it crawl (patch 0016)
	reFetchCmd = regexp.MustCompile(`(?:^|[;&|\s/])(?:wget|curl|tftp)\s+\S`)
	// what only the endless NAS prints
	reMazeOut = regexp.MustCompile(`NAS archive, mounted read-only|dump_[\w-]+_\d{4}\.sql\.gz|files_\d{4}\.tar\.zst`)
)

// gameStolen books secs of a visitor's time against trap: today's total per
// trap, today's most patient visitor, and the longest shell session ever.
func (b *brain) gameStolen(trap string, secs float64) {
	if secs <= 0 || trap == "" {
		return
	}
	b.rollDay(time.Now())
	g := b.game()
	g.Stolen[trap] += secs
	if g.Holder == nil || secs > g.Holder.Secs {
		g.Holder = &Holder{Trap: trap, Secs: secs}
	}
	if trap != "tarpit" && secs > g.LongShell {
		g.LongShell = secs
	}
	b.checkAchievements()
	b.gameDirty = true
}

// a returning bot sinks deeper: a little bonus for each one
func (b *brain) gameQuicksand() {
	b.rollDay(time.Now())
	b.addXP("tarpit", 10)
}

func (b *brain) gameBan() {
	b.rollDay(time.Now())
	b.game().Bans++
	b.addXP("bans", 25)
	b.weekly("bans", 1)
	b.checkAchievements()
}

// ---------- view for the dashboard ----------

// gameFor is the game as the private or the public page may see it.
func (b *brain) gameFor(public bool) map[string]any {
	v := b.gameView()
	if public {
		v["achievements"] = slices.DeleteFunc(v["achievements"].([]map[string]any), func(a map[string]any) bool { return privateAchievements[a["id"].(string)] })
	}
	return v
}

func (b *brain) gameView() map[string]any {
	now := time.Now()
	g := b.game()
	lv := levelOf(g.XP)
	start, next := levelStart(lv), levelStart(lv+1)
	nextRank := ""
	for _, r := range ranks {
		if r.Lv > lv {
			nextRank = r.Name
			break
		}
	}
	achs := make([]map[string]any, 0, len(achievements))
	for _, a := range slices.Concat(achievements, pastAchievements) {
		if g.Unlocked[a.ID] == "" && slices.ContainsFunc(pastAchievements, func(p achDef) bool { return p.ID == a.ID }) {
			continue
		}
		if a.Secret && g.Unlocked[a.ID] == "" {
			achs = append(achs, map[string]any{"id": a.ID, "name": "???", "desc": "???", "secret": true, "unlocked": false})
			continue
		}
		p := math.Min(a.Prog(g), a.Target)
		achs = append(achs, map[string]any{"id": a.ID, "name": a.Name, "desc": a.Desc, "target": a.Target, "secret": a.Secret,
			"progress": math.Floor(p), "unlocked": g.Unlocked[a.ID] != "", "date": g.Unlocked[a.ID]})
	}
	chs := []map[string]any{}
	key, _ := weekKey(now)
	for _, c := range weekChallenges(now) {
		p := 0.0
		if g.WeekKey == key {
			p = math.Min(g.WeekProg[c.ID], c.Target)
		}
		chs = append(chs, map[string]any{"id": c.ID, "name": c.Name, "unit": c.Unit, "target": c.Target,
			"progress": math.Floor(p*10) / 10, "reward": c.Reward, "done": g.WeekDone[c.ID] && g.WeekKey == key})
	}
	today := map[string]int{}
	stolen := map[string]float64{}
	var holder *Holder
	if g.TodayDay == now.Format("2006-01-02") {
		today, stolen, holder = g.TodaySrc, g.Stolen, g.Holder
	}
	return map[string]any{
		"xp": g.XP, "level": lv, "levelStart": start, "levelNext": next,
		"rank": rankOf(lv), "nextRank": nextRank, "ranks": ranks,
		"streak": g.Streak, "today": today,
		"achievements": achs, "challenges": chs, "weekEnds": weekEnd(now).UTC().Format(time.RFC3339),
		"unlocks": unlocks, "stolen": stolen, "holder": holder,
	}
}
