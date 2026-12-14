package main

// Gamification: XP, levels, ranks, achievements, weekly challenges, cosmetic unlocks.
// Everything here runs with brain.mu held, like the rest of the state.

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

type Game struct {
	XP         int               `json:"xp"`
	Streak     int               `json:"streak"`
	BestStreak int               `json:"bestStreak"`
	LastDay    string            `json:"lastDay"`
	Seen       map[string]bool   `json:"seen"` // countries ever seen
	Night      int               `json:"night"`
	Cmds       int               `json:"cmds"`
	Bans       int               `json:"bans"`
	TarpitSec  float64           `json:"tarpitSec"`
	MaxTrap    float64           `json:"maxTrap"`
	Bait       bool              `json:"bait"`
	Injection  bool              `json:"injection"`
	Bosses     int               `json:"bosses"`
	Ransoms    int               `json:"ransoms"`
	Heists     int               `json:"heists"`
	Agents     int               `json:"agents"`
	MaxMaze    int               `json:"maxMaze"`
	GPU        int               `json:"gpu"`
	MaxBurn    int               `json:"maxBurn"`
	AIOps      int               `json:"aiOps"`
	Docker     int               `json:"docker"`
	Unlocked   map[string]string `json:"unlocked"` // achievement id -> date

	TodayDay string         `json:"todayDay"`
	TodaySrc map[string]int `json:"todaySrc"`

	WeekKey       string             `json:"weekKey"`
	WeekProg      map[string]float64 `json:"weekProg"`
	WeekDone      map[string]bool    `json:"weekDone"`
	WeekCountries map[string]bool    `json:"weekCountries"`

	speciesFound int // filled from the bestiary before achievements are checked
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
}{{1, "Script Kiddie Hunter"}, {4, "Packet Ghoul"}, {7, "Ghost Operator"}, {10, "ICE Architect"}, {15, "Black Ice"}}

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
}

const achXP = 150

func flag(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

var achievements = []achDef{
	{"first_blood", "First blood", "Your very first ban", 1, func(g *Game) float64 { return float64(g.Bans) }},
	{"hourglass", "Hourglass", "A bot stuck in the tarpit for 6+ hours", 1, func(g *Game) float64 { return flag(g.MaxTrap >= 6*3600) }},
	{"bait", "Took the bait", "Someone read bank_credentials.txt", 1, func(g *Game) float64 { return flag(g.Bait) }},
	{"not_today", "Not today", "Prompt injection blocked by the AI shell", 1, func(g *Game) float64 { return flag(g.Injection) }},
	{"explorer", "Explorer", "Attacks from 10 countries", 10, func(g *Game) float64 { return float64(len(g.Seen)) }},
	{"globetrotter", "Globetrotter", "Attacks from 30 countries", 30, func(g *Game) float64 { return float64(len(g.Seen)) }},
	{"night_shift", "Night shift", "100 attacks between 3 and 6 am", 100, func(g *Game) float64 { return float64(g.Night) }},
	{"week_streak", "Always on", "A 7-day streak", 7, func(g *Game) float64 { return float64(g.BestStreak) }},
	{"chatterbox", "Chatterbox", "500 commands typed in the fake shell", 500, func(g *Game) float64 { return float64(g.Cmds) }},
	{"iron_curtain", "Iron curtain", "100 IPs banned", 100, func(g *Game) float64 { return float64(g.Bans) }},
	{"wall_of_ice", "Wall of ice", "1,000 IPs banned", 1000, func(g *Game) float64 { return float64(g.Bans) }},
	{"stolen_time", "Stolen time", "1,000 hours wasted by bots", 1000, func(g *Game) float64 { return g.TarpitSec / 3600 }},
	{"quicksand", "Quicksand", "A bot stuck in the tarpit for 24 hours", 1, func(g *Game) float64 { return flag(g.MaxTrap >= 24*3600) }},
	{"boss_fight", "Boss fight", "A human typed in the fake shell", 1, func(g *Game) float64 { return float64(g.Bosses) }},
	{"zoologist", "Zoologist", "8 species in the bestiary", 8, func(g *Game) float64 { return float64(g.speciesFound) }},
	{"ransom_collector", "Ransom collector", "5 ransom notes left in the fake databases", 5, func(g *Game) float64 { return float64(g.Ransoms) }},
	{"rabbit_hole", "Rabbit hole", "A crawler read 1,000 junk pages in the maze", 1000, func(g *Game) float64 { return float64(g.MaxMaze) }},
	{"rogue_ai", "Rogue AI", "An AI agent called the fake MCP tools", 1, func(g *Game) float64 { return float64(g.Agents) }},
	{"heist_foiled", "Heist foiled", "A bot tried to drain the fake wallet", 1, func(g *Game) float64 { return float64(g.Heists) }},
	{"machine_spotted", "Machine spotted", "An AI agent attacking the server was unmasked", 1, func(g *Game) float64 { return float64(g.AIOps) }},
	{"token_furnace", "Token furnace", "An AI agent went 25 steps down the token burner", 25, func(g *Game) float64 { return float64(g.MaxBurn) }},
	{"whale_watcher", "Whale watcher", "Someone tried to run a container on the fake Docker", 1, func(g *Game) float64 { return float64(g.Docker) }},
	{"gpu_heist", "GPU heist", "Someone tried to steal the fake GPU or the bait AI key", 1, func(g *Game) float64 { return float64(g.GPU) }},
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
}

var unlocks = []unlockDef{
	{"neon", "theme", "Cyan neon", 1, "#18f0ff"},
	{"blood", "theme", "Synthetic blood", 2, "#ff2a5f"},
	{"acid", "theme", "Acid", 4, "#f6ff3a"},
	{"holo", "theme", "Holographic", 8, "#b46bff"},
	{"phosphor", "theme", "Green phosphor", 10, "#39ff88"},
	{"wire", "globe", "Wireframe", 1, ""},
	{"hologlobe", "globe", "Holographic", 6, ""},
	{"click", "sound", "Terminal click", 3, ""},
	{"alarm", "sound", "ICE alarm", 8, ""},
	{"glitch", "effect", "Glitch on bans", 5, ""},
	{"crt", "effect", "CRT curvature", 9, ""},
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
	g.speciesFound = len(b.S.Species)
	for _, a := range achievements {
		if g.Unlocked[a.ID] != "" || a.Prog(g) < a.Target {
			continue
		}
		g.Unlocked[a.ID] = time.Now().Format("2006-01-02")
		b.toast("achievement", a.Name, a.Desc, achXP)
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
	b.weekly("cmds", 1)
	b.checkAchievements()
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
	for _, a := range achievements {
		p := math.Min(a.Prog(g), a.Target)
		achs = append(achs, map[string]any{"id": a.ID, "name": a.Name, "desc": a.Desc, "target": a.Target,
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
	if g.TodayDay == now.Format("2006-01-02") {
		today = g.TodaySrc
	}
	return map[string]any{
		"xp": g.XP, "level": lv, "levelStart": start, "levelNext": next,
		"rank": rankOf(lv), "nextRank": nextRank, "ranks": ranks,
		"streak": g.Streak, "today": today,
		"achievements": achs, "challenges": chs, "weekEnds": weekEnd(now).UTC().Format(time.RFC3339),
		"unlocks": unlocks,
	}
}
