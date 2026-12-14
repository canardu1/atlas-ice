package main

// Reads the decoy services' log (atlas-ice-lures) and Beelzebub's Telnet and MCP traps.
// Runs with brain.mu held.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DecoyStat counts what happened in one decoy.
type DecoyStat struct {
	Hits  int    `json:"hits"`  // every logged interaction
	Big   int    `json:"big"`   // the ones that matter: logins, notes, heists, tool calls...
	Last  string `json:"last"`  // time of the latest interaction
	Extra int    `json:"extra"` // decoy-specific: maze pages, bytes...
}

func (b *brain) decoy(id string, big bool, extra int) {
	if b.S.Decoys == nil {
		b.S.Decoys = map[string]*DecoyStat{}
	}
	d := b.S.Decoys[id]
	if d == nil {
		d = &DecoyStat{}
		b.S.Decoys[id] = d
	}
	d.Hits++
	if big {
		d.Big++
	}
	if extra > d.Extra {
		d.Extra = extra
	}
	d.Last = time.Now().UTC().Format(time.RFC3339)
	b.decoysDirty = true
}

type RansomNote struct {
	Where   string `json:"where"`
	Note    string `json:"note"`
	Country string `json:"country"`
	IP      string `json:"ip"`
	T       string `json:"t"`
}

var reEmail = regexp.MustCompile(`[\w.+-]+@[\w-]+\.[\w.-]+`)

func (b *brain) lureBan(ip, reason string) {
	if b.cfg.LureBan {
		go b.ban(ip, reason)
	}
}

func (b *brain) onLure(line string) {
	var e struct{ T, Trap, IP, Action, Detail string }
	if json.Unmarshal([]byte(line), &e) != nil {
		return
	}
	ip := clean(e.IP)
	if ip == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollDay(time.Now())
	g := b.game()
	p := b.profile(ip)
	d := e.Detail
	switch e.Trap + "/" + e.Action {
	case "maze/pages":
		n, _ := strconv.Atoi(d)
		if n > p.Maze {
			p.Maze = n
		}
		if n > g.MaxMaze {
			g.MaxMaze = n
		}
		if n >= 50 {
			p.Tags["crawler"] = true
		}
		b.addXP("lures", 1)
		switch {
		case n == 1:
			b.event(2, ip, "walked into the infinite archive")
		case n%100 == 0:
			b.event(2, ip, fmt.Sprintf("is %d junk pages deep in the maze", n))
		}
	case "wp/login":
		p.Logins++
		parts := strings.SplitN(d, " (try ", 2)
		p.Passwords = addUnique(p.Passwords, cut(parts[0], 40), 6)
		if up := strings.SplitN(parts[0], " / ", 2); len(up) == 2 {
			b.wallPassword(up[1])
		}
		tries := 0
		if len(parts) == 2 {
			tries, _ = strconv.Atoi(strings.TrimSuffix(parts[1], ")"))
		}
		if tries >= 3 {
			p.Tags["hammer"] = true
		}
		b.addXP("lures", 2)
		b.event(2, ip, "WordPress login "+cut(parts[0], 50)+" · answered one byte a second")
		if tries >= 10 {
			b.lureBan(ip, "WordPress brute force")
		}
	case "bait/file":
		p.Tags["secrets"] = true
		p.Sample = addUnique(p.Sample, "GET "+cut(d, 100), 6)
		b.addXP("lures", 25)
		b.event(2, ip, "grabbed the bait "+cut(d, 70))
		b.lureBan(ip, "took a bait file")
	case "es/probe":
		b.event(2, ip, "found the open Elasticsearch")
	case "es/list":
		b.event(2, ip, "listed the Elasticsearch indices")
	case "es/delete":
		b.addXP("lures", 5)
		b.event(2, ip, "deleted the index "+cut(d, 40))
	case "es/ransom", "redis/ransom":
		where := map[string]string{"es": "Elasticsearch", "redis": "Redis"}[e.Trap]
		p.Tags["ransom"] = true
		p.Sample = addUnique(p.Sample, "ransom note: "+cut(d, 100), 6)
		g.Ransoms++
		b.wallRansom(RansomNote{Where: where, Note: cut(d, 400), Country: p.Country, IP: ip, T: e.T})
		b.addXP("lures", 100)
		b.toast("ransom", "Ransom note collected", fmt.Sprintf("Left in %s from %s", where, orUnknown(p.Country)), 100)
		b.event(2, ip, "left a ransom note in "+where)
		b.lureBan(ip, "ransom note")
	case "redis/connect":
		b.event(2, ip, "found the open Redis")
	case "redis/config":
		p.Tags["squatter"] = true
		p.Sample = addUnique(p.Sample, "CONFIG SET "+cut(d, 90), 6)
		b.addXP("lures", 10)
		b.event(2, ip, "tried the Redis cron trick: CONFIG SET "+cut(d, 50))
		b.lureBan(ip, "Redis CONFIG SET")
	case "redis/payload":
		p.Tags["squatter"] = true
		b.event(2, ip, "planted a payload in Redis")
	case "redis/flush":
		b.event(2, ip, "wiped the Redis ("+d+")")
	case "redis/module":
		p.Tags["botnet"] = true
		b.event(2, ip, "tried to load a rogue Redis module")
		b.lureBan(ip, "Redis module")
	case "redis/cmd":
		p.Cmds++
		p.Sample = addUnique(p.Sample, "redis> "+cut(d, 100), 6)
	case "eth/rpc":
		if p.EthProbe == 0 {
			b.event(2, ip, "probed the Ethereum node ("+cut(d, 30)+")")
		}
		p.EthProbe++
	case "eth/unlock":
		b.event(2, ip, "tried to unlock the wallet")
	case "eth/heist":
		p.Tags["heist"] = true
		g.Heists++
		b.wallHeist(d)
		b.addXP("lures", 100)
		b.toast("heist", "Heist foiled", "Tried to drain the wallet to "+cut(d, 24), 100)
		b.event(2, ip, "tried to drain the wallet to "+cut(d, 44))
		b.lureBan(ip, "wallet heist")
	default:
		return
	}
	big := map[string]bool{"wp/login": true, "bait/file": true, "es/ransom": true, "redis/ransom": true, "redis/config": true,
		"redis/payload": true, "redis/module": true, "eth/heist": true, "eth/unlock": true, "es/delete": true}[e.Trap+"/"+e.Action]
	extra := 0
	if e.Trap == "maze" {
		extra, _ = strconv.Atoi(d)
		b.S.MazePages += 10
	}
	b.decoy(e.Trap, big, extra)
	b.reclassify(p)
	b.bestiaryDirty = true
}

// Beelzebub's MCP trap: an AI agent calling one of the fake tools.
func (b *brain) onMCP(ip, call string) {
	tool, args, _ := strings.Cut(call, "|")
	p := b.profile(ip)
	p.Tags["agent"] = true
	p.Cmds++
	p.Sample = addUnique(p.Sample, cut(tool+" "+args, 120), 6)
	g := b.game()
	g.Agents++
	b.addXP("lures", 50)
	if g.Agents == 1 || p.Cmds == 1 {
		b.toast("agent", "Rogue AI agent", "An agent is calling the fake tools: "+cut(tool, 30), 50)
	}
	b.decoy("mcp", true, 0)
	b.event(2, ip, "AI agent called "+cut(tool, 30)+" "+cut(args, 50))
	b.reclassify(p)
	b.lureBan(ip, "AI agent on the fake MCP server")
}

// ---------- wall of shame additions ----------

func (b *brain) wallRansom(n RansomNote) {
	w := b.wall()
	w.Ransoms = append([]RansomNote{n}, w.Ransoms...)
	if len(w.Ransoms) > 10 {
		w.Ransoms = w.Ransoms[:10]
	}
}

func (b *brain) wallHeist(to string) {
	w := b.wall()
	if w.Heists == nil {
		w.Heists = map[string]int{}
	}
	bump(w.Heists, cut(to, 66))
}

func ransomView(list []RansomNote, public bool) []RansomNote {
	out := make([]RansomNote, 0, 3)
	for _, n := range list {
		if len(out) == 3 {
			break
		}
		if public {
			n.IP = maskIP(n.IP)
			n.Note = reEmail.ReplaceAllString(sanitize(n.Note), "[email]")
		}
		out = append(out, n)
	}
	return out
}

func (b *brain) decoysView() map[string]any {
	out := map[string]any{"mazePages": b.S.MazePages}
	for k, v := range b.S.Decoys {
		out[k] = v
	}
	return out
}
