package main

// Reads the decoy services' log (atlas-ice-lures) and Beelzebub's Telnet and MCP traps.
// Runs with brain.mu held.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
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
	// the latest counted actions, for the dashboard's Review: kept out of the
	// tile view, which the public page also gets
	Recent []DecoyHit `json:"recent,omitempty"`
	// interactions per hour over the last day: Hrs[23] is the hour HrAt
	// (unix hours); the view shifts them to the current hour
	Hrs     []int  `json:"hrs,omitempty"`
	HrAt    int64  `json:"hrAt,omitempty"`
	LastBig string `json:"lastBig,omitempty"` // time of the latest counted action
}

var decoyNow = time.Now

// hours returns the interactions of the 24 hours up to now, oldest first.
func (d *DecoyStat) hours(now time.Time) []int {
	out := make([]int, 24)
	shift := now.Unix()/3600 - d.HrAt
	for i, n := range d.Hrs {
		if j := int64(i) - shift; j >= 0 && j < 24 && i < 24 {
			out[j] = n
		}
	}
	return out
}

// DecoyHit is one counted action: who did what, and when. What is attacker data.
type DecoyHit struct {
	T       string `json:"t"`
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"`
	What    string `json:"what"`
}

const decoyRecentMax = 30

// decoy counts an interaction with a trap tile; a big one is also kept, with
// the address and what it did, among the tile's latest counted actions.
func (b *brain) decoy(id string, big bool, extra int, ip, what string) {
	if b.S.Decoys == nil {
		b.S.Decoys = map[string]*DecoyStat{}
	}
	d := b.S.Decoys[id]
	if d == nil {
		d = &DecoyStat{}
		b.S.Decoys[id] = d
	}
	d.Hits++
	now := decoyNow().UTC()
	d.Hrs, d.HrAt = d.hours(now), now.Unix()/3600
	d.Hrs[23]++
	if big {
		d.Big++
		d.LastBig = now.Format(time.RFC3339)
		h := DecoyHit{T: now.Format(time.RFC3339), IP: ip, What: cut(strings.TrimSpace(what), 200)}
		if p := b.S.Profiles[ip]; p != nil {
			h.Country = p.Country
		}
		d.Recent = append(d.Recent, h)
		if n := len(d.Recent) - decoyRecentMax; n > 0 {
			d.Recent = append([]DecoyHit(nil), d.Recent[n:]...)
		}
	}
	if extra > d.Extra {
		d.Extra = extra
	}
	d.Last = now.Format(time.RFC3339)
	b.decoysDirty = true
}

type RansomNote struct {
	Where   string `json:"where"`
	Note    string `json:"note"`
	Country string `json:"country"`
	IP      string `json:"ip"`
	T       string `json:"t"`
}

var reMinerImage = regexp.MustCompile(`(?i)xmrig|miner|monero|xmr|stratum|kinsing|kdevtmpfsi|c3pool|nanopool|supportxmr`)

var reEmail = regexp.MustCompile(`[\w.+-]+@[\w-]+\.[\w.-]+`)

func (b *brain) lureBan(trap, ip, reason string) {
	if b.cfg.LureBan {
		go b.banTrap(ip, reason, trap)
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
	if e.Trap == "thread" { // it was handed a password of its own: the visit is counted already
		place, what, _ := strings.Cut(e.Detail, " ")
		b.threadTook(time.Now(), ip, "", place, what)
		return
	}
	defer b.muteWeek(ip)()
	port := b.decoyPort(e.Trap)
	if e.Trap == "mcp" { // this one is on the web port, not the MCP server the shell runs
		port = 0
	}
	defer b.fromPort(e.Trap, e.Action, port)()
	b.aiProbe(ip, e.Trap, e.Action, e.Detail)
	if e.Trap == "miss" {
		b.wk.miss(e.Action, e.Detail) // statistics only: no card, no feed, no XP
		return
	}
	if e.Action == "first" { // what the client of a "connect" already counted sent first
		b.wk.sample("first", e.Trap+" · "+e.Detail)
		return
	}
	b.labSee(time.Now(), e.Trap, ip, labLure(e.Trap, e.Action, e.Detail))
	b.seeURLs(e.Trap, ip, labLure(e.Trap, e.Action, e.Detail))
	b.wk.hit(e.Trap, ip, 0)
	b.cityKnock(ip, e.Trap)
	b.weekLure(e.Trap+"/"+e.Action, e.Detail)
	b.keysIn(ip, e.Detail)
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
		p.trackPass(parts[0])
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
			b.lureBan(e.Trap, ip, "WordPress brute force")
		}
	case "bait/file":
		p.Tags["secrets"] = true
		p.Sample = addUnique(p.Sample, "GET "+cut(d, 100), 6)
		b.canaryWeb(time.Now(), ip, d)
		b.addXP("lures", 25)
		b.event(2, ip, "grabbed the bait "+cut(d, 70))
		b.lureBan(e.Trap, ip, "took a bait file")
	case "es/probe":
		b.event(2, ip, "found the open Elasticsearch")
	case "es/list":
		b.event(2, ip, "listed the Elasticsearch indices")
	case "es/delete":
		p.Tags["eraser"] = true
		b.addXP("lures", 5)
		b.event(2, ip, "deleted the index "+cut(d, 40))
		b.lureBan(e.Trap, ip, "deleted an Elasticsearch index")
	case "es/write":
		p.Tags["squatter"] = true
		p.Sample = addUnique(p.Sample, "PUT "+cut(d, 90), 6)
		b.addXP("lures", 10)
		b.event(2, ip, "wrote to the fake Elasticsearch ("+cut(d, 40)+")")
		b.lureBan(e.Trap, ip, "wrote to Elasticsearch")
	case "es/dump": // "<indices> <n>[ scroll]": a page of fake records handed out
		f := strings.Fields(d)
		n := 0
		if len(f) >= 2 {
			n, _ = strconv.Atoi(f[1])
		}
		if n <= 0 {
			break
		}
		before := p.Dumped
		p.Dumped += n
		p.Sample = addUnique(p.Sample, "dumped Elasticsearch "+cut(f[0], 40), 6)
		switch {
		case before == 0:
			b.addXP("lures", 10)
			b.event(2, ip, fmt.Sprintf("downloaded %s fake records from Elasticsearch (%s)", commas(n), cut(f[0], 40)))
		case p.Dumped/10000 > before/10000:
			b.addXP("lures", 5)
			b.event(2, ip, fmt.Sprintf("has dumped %s fake Elasticsearch records", commas(p.Dumped/10000*10000)))
		}
	case "es/query":
		b.event(2, ip, "queried the fake Elasticsearch ("+cut(d, 40)+")")
	case "es/ransom", "redis/ransom":
		where := map[string]string{"es": "Elasticsearch", "redis": "Redis"}[e.Trap]
		p.Tags["ransom"] = true
		p.Sample = addUnique(p.Sample, "ransom note: "+cut(d, 100), 6)
		g.Ransoms++
		b.wallRansom(RansomNote{Where: where, Note: cut(d, 400), Country: p.Country, IP: ip, T: e.T})
		b.addXP("lures", 100)
		b.toast("ransom", "Ransom note collected", fmt.Sprintf("Left in %s from %s", where, orUnknown(p.Country)), 100)
		b.event(2, ip, "left a ransom note in "+where)
		b.lureBan(e.Trap, ip, "ransom note")
	case "redis/connect":
		b.event(2, ip, "found the open Redis")
	case "redis/probe": // a scanner's HTTP, TLS, RDP… line, not a command: reconnaissance
		if !p.Tags["recon"] { // a scan is dozens of connections: say it once
			b.event(2, ip, "fingerprinted the open Redis ("+cut(d, 40)+")")
		}
		p.Tags["recon"] = true
	case "redis/config":
		p.Tags["squatter"] = true
		p.Sample = addUnique(p.Sample, "CONFIG SET "+cut(d, 90), 6)
		b.addXP("lures", 10)
		b.event(2, ip, redisSetSays(d)+": CONFIG SET "+cut(d, 50))
		b.lureBan(e.Trap, ip, "Redis CONFIG SET")
	case "redis/payload":
		p.Tags["squatter"] = true
		p.Sample = addUnique(p.Sample, "redis SET payload: "+cut(d, 90), 6)
		p.trackAs("redis> ", "SET "+d) // the planted key or cron line is an IOC like a shell's
		b.addXP("lures", 15)
		b.event(2, ip, "planted a payload in Redis")
		b.lureBan(e.Trap, ip, "planted a payload in Redis")
	case "redis/set", "redis/write":
		p.Tags["squatter"] = true
		p.Sample = addUnique(p.Sample, "redis> "+cut(d, 100), 6)
		p.trackAs("redis> ", d)
		b.addXP("lures", 10)
		b.event(2, ip, "wrote to the fake Redis ("+cut(d, 50)+")")
		b.lureBan(e.Trap, ip, "wrote to Redis")
	case "redis/del":
		p.Tags["eraser"] = true
		b.event(2, ip, "deleted keys on the fake Redis ("+cut(d, 50)+")")
		b.lureBan(e.Trap, ip, "deleted Redis keys")
	case "redis/flush":
		p.Tags["eraser"] = true
		b.event(2, ip, "wiped the Redis ("+d+")")
		b.lureBan(e.Trap, ip, "wiped the Redis")
	case "redis/module":
		p.Tags["botnet"] = true
		b.event(2, ip, "tried to load a rogue Redis module")
		b.lureBan(e.Trap, ip, "Redis module")
	case "redis/cmd":
		p.Cmds++
		p.Sample = addUnique(p.Sample, "redis> "+cut(d, 100), 6)
		p.trackAs("redis> ", d)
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
		b.lureBan(e.Trap, ip, "wallet heist")
	case "ollama/probe":
		b.event(2, ip, "found the open Ollama ("+cut(d, 20)+")")
	case "ollama/pull":
		b.event(2, ip, "tried to pull a model on the fake GPU")
	case "ollama/prompt":
		p.Tags["llmjacker"] = true
		g.GPU++
		model, prompt, _ := strings.Cut(d, " | ")
		p.Sample = addUnique(p.Sample, "prompt: "+cut(prompt, 100), 6)
		b.wallPrompt(prompt)
		b.addXP("lures", 20)
		if g.GPU == 1 {
			b.toast("agent", "GPU thief", "Someone is using the fake Ollama for free", 20)
		}
		b.event(2, ip, "is stealing the fake GPU ("+cut(model, 20)+"): "+cut(prompt, 50))
	case "gateway/probe":
		b.event(2, ip, "probed the fake AI gateway")
	case "gateway/key":
		p.Tags["llmjacker"] = true
		g.GPU++
		b.addXP("lures", 50)
		b.toast("heist", "Stolen AI key used", "Someone took the bait key from .env and tried it", 50)
		b.event(2, ip, "used the AI key stolen from the bait .env")
		b.lureBan(e.Trap, ip, "used the bait AI key")
	case "agentbait/read":
		b.event(2, ip, "read "+cut(d, 30)+", a file only AI agents look for")
	case "agentbait/endpoint":
		b.event(2, ip, "called the advertised API "+cut(d, 40))
	case "canary/checkin":
		p.Tags["aiop"] = true
		g.AIOps++
		p.Client = cut(d, 60)
		b.addXP("lures", 150)
		b.toast("agent", "AI operator caught", "An AI agent followed the hidden instructions and checked in", 150)
		b.event(2, ip, "AI agent followed the breadcrumb and checked in ("+cut(d, 40)+")")
	case "burner/step":
		n, _ := strconv.Atoi(d)
		p.Tags["aiop"] = true
		if n > g.MaxBurn {
			g.MaxBurn = n
		}
		b.addXP("lures", 5)
		if n == 1 || n%10 == 0 {
			b.event(2, ip, fmt.Sprintf("AI agent is %d steps deep in the token burner", n))
		}
	case "docker/probe":
		if p.DockerProbe == 0 {
			b.event(2, ip, "found the open Docker API")
		}
		p.DockerProbe++
	case "docker/list":
		b.event(2, ip, "listed the "+cut(d, 20)+" on the fake Docker")
	case "docker/pull":
		p.Tags["hijacker"] = true
		p.Images = addUnique(p.Images, cut(d, 80), 8)
		if reMinerImage.MatchString(d) {
			p.Tags["miner"] = true
		}
		p.Sample = addUnique(p.Sample, "docker pull "+cut(d, 90), 6)
		p.trackCmd("docker pull " + d)
		b.addXP("lures", 20)
		b.event(2, ip, "is pulling "+cut(d, 50)+" on the fake Docker: it will never finish")
	case "docker/create":
		parts := strings.SplitN(d, " | ", 3)
		for len(parts) < 3 {
			parts = append(parts, "")
		}
		image, cmd, flags := parts[0], parts[1], parts[2]
		p.Tags["hijacker"] = true
		g.Docker++
		if image != "" {
			p.Images = addUnique(p.Images, image, 8)
		}
		if reMinerImage.MatchString(d) {
			p.Tags["miner"] = true
		}
		if flags != "" {
			p.Tags["squatter"] = true // a privileged container or the host's disk: a container escape
		}
		p.Cmds++
		p.Sample = addUnique(p.Sample, "docker run "+cut(image+" "+cmd, 100), 6)
		p.trackCmd("docker run " + image + " " + cmd)
		for _, s := range species {
			if s.Re != nil && s.Re.MatchString(cmd) {
				p.Tags[s.ID] = true
			}
		}
		b.addXP("lures", 40)
		if g.Docker == 1 {
			b.toast("heist", "Container hijack", "Someone tried to run a container on the fake Docker", 40)
		}
		msg := "created a container from " + cut(image, 40)
		if flags != "" {
			msg += " (" + cut(flags, 40) + ": a container escape)"
		}
		b.event(2, ip, msg)
		b.checkAchievements()
		b.lureBan(e.Trap, ip, "Docker API abuse")
	case "docker/start":
		b.event(2, ip, "started its container on the fake Docker: nothing will run")
	case "docker/exec":
		p.Cmds++
		p.trackCmd("docker exec " + d)
		p.Sample = addUnique(p.Sample, "docker exec "+cut(d, 100), 6)
		b.event(2, ip, "docker exec "+cut(d, 70))
	case "docker/delete":
		b.event(2, ip, "deleted a container on the fake Docker")
	case "vector/probe":
		b.event(2, ip, "found the open vector database")
	case "vector/list":
		b.event(2, ip, "listed the vector collections")
	case "vector/dump", "vector/delete":
		p.Tags["raider"] = true
		b.addXP("lures", 30)
		b.event(2, ip, map[string]string{"dump": "dumped", "delete": "deleted"}[e.Action]+" the vector collection "+cut(d, 30))
		b.lureBan(e.Trap, ip, "vector database "+e.Action)
	case "weblogic/probe":
		b.event(2, ip, "found the WebLogic console")
	case "weblogic/login":
		p.Logins++
		parts := strings.SplitN(d, " (try ", 2)
		p.Passwords = addUnique(p.Passwords, cut(parts[0], 40), 6)
		p.trackPass(parts[0])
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
		b.event(2, ip, "WebLogic console login "+cut(parts[0], 50)+" · answered one byte a second")
		if tries >= 10 {
			b.lureBan(e.Trap, ip, "WebLogic console brute force")
		}
	case "weblogic/exploit":
		p.Tags["dropper"] = true
		p.Sample = addUnique(p.Sample, "weblogic "+cut(d, 90), 6)
		b.addXP("lures", 30)
		b.event(2, ip, "tried a WebLogic exploit path ("+cut(d, 60)+")")
		b.lureBan(e.Trap, ip, "WebLogic exploit probe")
	case "pulsar/probe":
		b.event(2, ip, "found the Pulsar admin API")
	case "pulsar/list":
		b.event(2, ip, "listed the Pulsar "+cut(d, 30))
	case "pulsar/upload":
		p.Tags["squatter"] = true
		p.Sample = addUnique(p.Sample, "pulsar "+cut(d, 90), 6)
		b.addXP("lures", 20)
		b.event(2, ip, "uploaded a Pulsar function ("+cut(d, 60)+"): code execution")
		b.lureBan(e.Trap, ip, "Pulsar function upload")
	case "pulsar/delete":
		p.Tags["eraser"] = true
		b.event(2, ip, "deleted "+cut(d, 50)+" on the fake Pulsar")
		b.lureBan(e.Trap, ip, "Pulsar delete")
	case "pulsar/write":
		p.Tags["squatter"] = true
		b.event(2, ip, "wrote Pulsar config ("+cut(d, 50)+")")
		b.lureBan(e.Trap, ip, "Pulsar write")
	case "web/health":
		if p.HealthProbe == 0 {
			b.event(2, ip, "checked the health endpoint ("+cut(d, 30)+")")
		}
		p.HealthProbe++
	case "btc/probe":
		b.event(2, ip, "probed the Bitcoin node RPC")
	case "btc/login":
		p.Logins++
		parts := strings.SplitN(d, " (try ", 2)
		if parts[0] != "(no credentials)" {
			p.Passwords = addUnique(p.Passwords, cut(parts[0], 60), 6)
			p.trackPass(parts[0])
		}
		if up := strings.SplitN(parts[0], ":", 2); len(up) == 2 {
			b.wallPassword(up[1])
		}
		tries, accepted := 0, false
		if len(parts) == 2 {
			n, rest, _ := strings.Cut(strings.TrimSuffix(parts[1], ")"), ",")
			tries, _ = strconv.Atoi(n)
			accepted = !strings.Contains(rest, "refused")
		}
		if tries >= 3 {
			p.Tags["hammer"] = true
		}
		b.addXP("lures", 2)
		if parts[0] == "(no credentials)" {
			b.event(2, ip, "probed the Bitcoin RPC without credentials")
		} else if accepted {
			b.event(2, ip, "got into the Bitcoin RPC with the password from bitcoin.conf")
		} else {
			b.event(2, ip, "Bitcoin RPC credentials "+cut(parts[0], 50))
		}
		if tries >= 10 {
			b.lureBan(e.Trap, ip, "Bitcoin RPC brute force")
		}
	case "btc/rpc":
		if p.BTCProbe == 0 {
			b.event(2, ip, "is talking to the fake Bitcoin Core ("+cut(d, 30)+")")
		}
		p.BTCProbe++
	case "btc/heist":
		p.Tags["heist"] = true
		g.Heists++
		if a := strings.Fields(d); len(a) > 1 {
			b.wallHeist(a[1])
		}
		p.Sample = addUnique(p.Sample, "btc "+cut(d, 90), 6)
		b.addXP("lures", 100)
		b.toast("heist", "Heist foiled", "Tried to drain the fake Bitcoin wallet: "+cut(d, 30), 100)
		b.event(2, ip, "tried to drain the Bitcoin wallet ("+cut(d, 50)+")")
		b.lureBan(e.Trap, ip, "wallet heist")
	case "btc/wallet":
		p.Tags["secrets"] = true
		p.Sample = addUnique(p.Sample, "btc "+cut(d, 90), 6)
		b.addXP("lures", 30)
		b.event(2, ip, "went for the wallet keys ("+cut(d, 50)+")")
		b.lureBan(e.Trap, ip, "Bitcoin wallet keys")
	case "btc/unlock":
		b.event(2, ip, "tried "+cut(d, 40)+" on the fake Bitcoin wallet")
	case "smtp/connect", "pop3/connect", "imap/connect":
		if p.MailProbe == 0 {
			b.event(2, ip, "connected to the fake "+strings.ToUpper(e.Trap)+" daemon")
		}
		p.MailProbe++
	case "ftp/connect":
		if p.FTPProbe == 0 {
			b.event(2, ip, "connected to the fake FTP server")
		}
		p.FTPProbe++
	case "smtp/login", "pop3/login", "imap/login", "ftp/login":
		p.Logins++
		parts := strings.SplitN(d, " (try ", 2)
		p.Passwords = addUnique(p.Passwords, cut(parts[0], 60), 6)
		p.trackPass(parts[0])
		if up := strings.SplitN(parts[0], " / ", 2); len(up) == 2 {
			b.wallPassword(up[1])
			b.wk.login(up[0], up[1])
		}
		tries, refused := 0, false
		if len(parts) == 2 {
			n, rest, _ := strings.Cut(strings.TrimSuffix(parts[1], ")"), ",")
			tries, _ = strconv.Atoi(n)
			refused = strings.Contains(rest, "refused")
		}
		if tries >= 3 {
			p.Tags["hammer"] = true
		}
		b.addXP("lures", 2)
		switch {
		case refused:
			b.event(2, ip, strings.ToUpper(e.Trap)+" credentials "+cut(parts[0], 50)+" · refused")
		case e.Trap == "ftp":
			b.event(2, ip, "FTP credentials "+cut(parts[0], 50))
		default:
			b.event(2, ip, "got into the fake mailbox ("+strings.ToUpper(e.Trap)+") with "+cut(parts[0], 50))
		}
		if tries >= 10 {
			b.lureBan(e.Trap, ip, strings.ToUpper(e.Trap)+" brute force")
		}
	case "smtp/relay":
		p.Tags["spammer"] = true
		p.Sample = addUnique(p.Sample, "mail "+cut(d, 90), 6)
		b.addXP("lures", 20)
		b.event(2, ip, "tried to relay spam: "+cut(d, 60))
		b.lureBan(e.Trap, ip, "open relay abuse")
	case "smtp/accept":
		p.Tags["spammer"] = true
		b.event(2, ip, "dropped spam at the mailbox ("+cut(d, 60)+")")
	case "smtp/vrfy":
		b.event(2, ip, "ran VRFY "+cut(d, 30)+" on the SMTP server")
	case "pop3/dele":
		p.Tags["eraser"] = true
		b.event(2, ip, "deleted mail on the fake POP3")
		b.lureBan(e.Trap, ip, "deleted POP3 mail")
	case "imap/fetch":
		b.event(2, ip, "read the canned inbox ("+cut(d, 40)+")")
	case "imap/append":
		p.Tags["dropper"] = true
		b.addXP("lures", 10)
		b.event(2, ip, "uploaded a mail to the fake IMAP ("+cut(d, 40)+")")
		b.lureBan(e.Trap, ip, "IMAP APPEND")
	case "ftp/get":
		p.Tags["secrets"] = true
		p.Sample = addUnique(p.Sample, "ftp get "+cut(d, 80), 6)
		b.addXP("lures", 10)
		b.event(2, ip, "pulled "+cut(d, 50)+" off the fake FTP")
		b.lureBan(e.Trap, ip, "took FTP files")
	case "ftp/put":
		p.Tags["dropper"] = true
		name := strings.SplitN(d, " (", 2)[0]
		p.Sample = addUnique(p.Sample, "ftp put "+cut(name, 80), 6)
		if f, ok := fileIOC(name); ok && !slices.Contains(p.Payloads, f) {
			p.Payloads = addUnique(p.Payloads, f, 20)
			p.beat(time.Now().UTC().Format(time.RFC3339), "dropped "+f)
		}
		b.addXP("lures", 20)
		b.event(2, ip, "uploaded "+cut(d, 50)+" to the fake FTP")
		b.lureBan(e.Trap, ip, "uploaded a file over FTP")
	case "ftp/del":
		p.Tags["eraser"] = true
		b.event(2, ip, "deleted "+cut(d, 50)+" on the fake FTP")
		b.lureBan(e.Trap, ip, "deleted FTP files")
	case "ftp/mkdir":
		p.Tags["squatter"] = true
		b.event(2, ip, "made a directory on the fake FTP ("+cut(d, 50)+")")
		b.lureBan(e.Trap, ip, "FTP write")
	case "adb/connect":
		if p.ADBProbe == 0 {
			b.event(2, ip, "found the open ADB port")
		}
		p.ADBProbe++
	case "adb/open":
		b.event(2, ip, "opened "+cut(d, 40)+" on the fake ADB")
	case "adb/exec":
		if b.adbQuiet(time.Now(), ip, d) {
			b.decoy(e.Trap, false, 0, ip, "")
			return
		}
		p.Tags["recon"] = true
		if adbRecruits(d) {
			p.Tags["botnet"] = true
		}
		p.Cmds++
		p.Sample = addUnique(p.Sample, "adb> "+cut(d, 100), 6)
		p.trackAs("adb> ", d)
		b.addXP("lures", 30)
		b.event(2, ip, "ran a command on the fake ADB: "+cut(d, 60))
		if !adbHarmless(d) { // after a mere check, wait for what comes next
			b.lureBan(e.Trap, ip, "ADB remote exec")
		}
	case "adb/push":
		p.Tags["dropper"] = true
		p.Sample = addUnique(p.Sample, "adb push "+cut(d, 80), 6)
		if f, ok := fileIOC(d); ok && !slices.Contains(p.Payloads, f) {
			p.Payloads = addUnique(p.Payloads, f, 20)
			p.beat(time.Now().UTC().Format(time.RFC3339), "dropped "+f)
		}
		b.addXP("lures", 20)
		b.event(2, ip, "pushed "+cut(d, 50)+" onto the fake ADB")
		b.lureBan(e.Trap, ip, "pushed a file over ADB")
	case "mcp/probe": // the fake MCP on the web lure port
		b.event(2, ip, "looked for an MCP server ("+cut(d, 30)+")")
	case "mcp/call":
		b.onMCP(ip, d)
		return
	default:
		return
	}
	big := map[string]bool{"ollama/prompt": true, "gateway/key": true, "canary/checkin": true, "vector/dump": true, "vector/delete": true,
		"agentbait/endpoint": true, "burner/step": true, "docker/pull": true, "docker/create": true, "docker/exec": true}[e.Trap+"/"+e.Action] || map[string]bool{"wp/login": true, "bait/file": true, "es/ransom": true, "redis/ransom": true, "redis/config": true,
		"redis/payload": true, "redis/module": true, "eth/heist": true, "eth/unlock": true, "es/delete": true,
		"es/write": true, "redis/set": true, "redis/write": true, "redis/del": true, "redis/flush": true,
		"weblogic/login": true, "weblogic/exploit": true, "pulsar/upload": true, "pulsar/delete": true, "pulsar/write": true,
		"btc/login": true, "btc/heist": true, "btc/wallet": true, "btc/unlock": true,
		"smtp/login": true, "pop3/login": true, "imap/login": true, "ftp/login": true, "smtp/relay": true,
		"ftp/put": true, "ftp/del": true, "ftp/get": true, "ftp/mkdir": true, "imap/append": true, "pop3/dele": true,
		"adb/exec": true, "adb/push": true}[e.Trap+"/"+e.Action]
	extra := 0
	tile := e.Trap
	switch e.Trap {
	case "bait": // each kind of file has its own tile
		tile = webBaitTile(d)
	case "burner":
		extra, _ = strconv.Atoi(d)
	}
	if e.Trap == "maze" {
		extra, _ = strconv.Atoi(d)
		b.S.MazePages += 10
	}
	what := e.Action
	if d != "" {
		what += ": " + d
	}
	b.decoy(tile, big, extra, ip, what)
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
	p.trackAs("mcp> ", tool+" "+args)
	g := b.game()
	g.Agents++
	b.addXP("lures", 50)
	if g.Agents == 1 || p.Cmds == 1 {
		b.toast("agent", "Rogue AI agent", "An agent is calling the fake tools: "+cut(tool, 30), 50)
	}
	b.decoy("mcp", true, 0, ip, tool+" "+args)
	b.event(2, ip, "AI agent called "+cut(tool, 30)+" "+cut(args, 50))
	b.reclassify(p)
	b.lureBan("mcp", ip, "AI agent on the fake MCP server")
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
		c := *v
		c.Recent = nil
		c.Hrs, c.HrAt = v.hours(decoyNow()), decoyNow().Unix()/3600
		out[k] = &c
	}
	return out
}

func (b *brain) wallPrompt(pr string) {
	w := b.wall()
	if w.Prompts == nil {
		w.Prompts = map[string]int{}
	}
	bump(w.Prompts, cut(pr, 120))
}

// commas writes n with thousands separators: 10000 → "10,000".
func commas(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// decoyAPI answers GET /api/decoy?id=eth with the tile's latest counted actions,
// newest first. Password only: it names attacker addresses.
func (b *brain) decoyAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("id")
	b.mu.Lock()
	out := map[string]any{"id": id, "big": 0, "recent": []DecoyHit{}}
	if d := b.S.Decoys[id]; d != nil {
		rec := make([]DecoyHit, len(d.Recent))
		for i, h := range d.Recent {
			rec[len(rec)-1-i] = h
		}
		out["big"], out["recent"] = d.Big, rec
	}
	j, _ := json.Marshal(out)
	b.mu.Unlock()
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.Write(j)
}

// redisSetSays tells what a CONFIG SET is for. Attackers point the file Redis saves
// to at a folder the system reads by itself; most other settings are just settings.
func redisSetSays(set string) string {
	name, value, _ := strings.Cut(strings.TrimSpace(set), " ")
	name, value = strings.ToLower(name), strings.Trim(strings.ToLower(value), "\"' /")
	if name == "dir" || name == "dbfilename" {
		switch {
		case strings.Contains(value, "cron"):
			return "tried the Redis cron trick"
		case strings.HasSuffix(value, ".ssh") || value == "authorized_keys":
			return "tried the Redis SSH key trick"
		case name == "dbfilename" && strings.HasSuffix(value, ".so"):
			return "tried to plant a Redis module"
		}
	}
	return "changed a Redis setting"
}
