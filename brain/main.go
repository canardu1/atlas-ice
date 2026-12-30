// ATLAS//ICE brain: reads the traps' logs, decides bans, feeds the live dashboard.
// Standard library only, so it builds into one static binary.
package main

import (
	"bufio"
	"bytes"
	"context"
	crand "crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed public/index.html
var indexHTML []byte

//go:embed public/charts.html
var chartsHTML []byte

//go:embed public/lab.html
var labHTML []byte

//go:embed public/machine.html
var machineHTML []byte

//go:embed public/perimeter.html
var perimeterHTML []byte

//go:embed public/cover.html
var coverHTML []byte

//go:embed public/city.html
var cityHTML []byte

//go:embed public/braindance.html
var braindanceHTML []byte

//go:embed public/icebreaker.html
var breakerHTML []byte

var version = "dev"

// ---------- config ----------

type config struct {
	Listen, EndlesshDir, BeelzebubLog, DataDir    string
	DashLAN                                       bool // also answer the local network, see lan.go
	CSURL, CSBouncerKey, CSMachineID, CSMachinePW string
	BanDuration                                   string
	BanAfterCmds                                  int
	BanOnSessionEnd                               bool
	HumanBan                                      bool
	IceComments                                   bool
	CanaryKey                                     string // the AWS canary key in the bait files, if set
	SessionIdleMin                                int
	ShellPort, TelnetPort                         int
	KickFile                                      string
	BreakerFile, BreakerAck                       string // what we ask scripts/breaker.sh, and its answer
	OutMax, SessionOutMax                         int
	Allow                                         []string
	Geo, DashUser, DashPass, NodeName             string
	HomeLat, HomeLon                              float64
	Public                                        bool
	Siem                                          string         // off, sentinel or ecs
	WebPort                                       int            // the web decoys on their own port
	Ports                                         map[string]int // the public port of each decoy
	LuresLog                                      string
	GalahLog, GoPotLog                            string
	Lures, Galah, GoPot                           string // what the installer armed: LURES, GALAH, GOPOT
	LureBan                                       bool
	AbuseKey                                      string
	AbuseAuto                                     bool
	AbuseDaily                                    int
	URLhausKey                                    string
	SpamhausKey, NetcraftEmail                    string
	URLhausDaily                                  int
	ReportToken                                   string
	ReadTokenHash                                 string // SHA-256 of the read-only token, see bridge.go
	PerimeterFile                                 string // summary of the real systems (perimeter.go)
	StoppedFile                                   string // packets the firewall stopped (blackice.go)
	PerimeterOff                                  bool
}

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}
func envInt(k string, d int) int {
	if n, err := strconv.Atoi(env(k, "")); err == nil {
		return n
	}
	return d
}
func envFloat(k string, d float64) float64 {
	if n, err := strconv.ParseFloat(env(k, ""), 64); err == nil {
		return n
	}
	return d
}

func loadConfig() config {
	var allow []string
	for _, s := range strings.Split(env("ALLOWLIST", ""), ",") {
		if s = strings.TrimSpace(s); s != "" {
			allow = append(allow, s)
		}
	}
	cfg := config{
		Listen:          env("LISTEN", "127.0.0.1:8090"),
		DashLAN:         env("DASH_LAN", "false") == "true",
		EndlesshDir:     env("ENDLESSH_DIR", "/var/log/atlas-ice/tarpit"),
		BeelzebubLog:    env("BEELZEBUB_LOG", "/var/log/atlas-ice/shell/beelzebub.log"),
		DataDir:         env("DATA_DIR", "/var/lib/atlas-ice"),
		CSURL:           strings.TrimRight(env("CS_URL", "http://127.0.0.1:8099"), "/"),
		CSBouncerKey:    env("CS_BOUNCER_KEY", ""),
		CSMachineID:     env("CS_MACHINE_ID", "atlas-ice-brain"),
		CSMachinePW:     env("CS_MACHINE_PASSWORD", ""),
		BanDuration:     env("BAN_DURATION", "24h"),
		BanAfterCmds:    envInt("BAN_AFTER_CMDS", 6),
		BanOnSessionEnd: env("BAN_ON_SESSION_END", "true") != "false",
		HumanBan:        env("HUMAN_BAN", "false") == "true",
		IceComments:     env("ICE_COMMENTS", "true") != "false",
		CanaryKey:       env("BAIT_AWS_KEY_ID", ""),
		SessionIdleMin:  envInt("SESSION_IDLE_MIN", 15),
		ShellPort:       envInt("SHELL_PORT", 2223),
		TelnetPort:      envInt("TELNET_PORT", 23),
		KickFile:        env("KICK_FILE", ""),
		BreakerAck:      env("BREAKER_ACK", "/run/atlas-ice-breaker/ack"),
		OutMax:          envInt("OUT_MAX", 128<<10),
		SessionOutMax:   envInt("SESSION_OUT_MAX", 512<<10),
		Allow:           allow,
		Geo:             env("GEO", "ip-api"),
		DashUser:        env("DASH_USER", "admin"),
		DashPass:        env("DASH_PASS", ""),
		NodeName:        env("NODE_NAME", "Node"),
		HomeLat:         envFloat("HOME_LAT", 43.46),
		HomeLon:         envFloat("HOME_LON", 11.88),
		Public:          env("PUBLIC_PAGE", "false") == "true",
		LuresLog:        env("LURES_LOG", "/var/log/atlas-ice/lures/lures.log"),
		GalahLog:        env("GALAH_LOG", "/var/log/atlas-ice/galah/events.jsonl"),
		PerimeterFile:   env("PERIMETER_FILE", "/var/lib/atlas-ice-perimeter/perimeter.json"),
		StoppedFile:     env("STOPPED_FILE", "/run/atlas-ice-wall/stopped"),
		PerimeterOff:    env("PERIMETER", "true") == "false",
		GoPotLog:        env("GOPOT_LOG", "/var/log/atlas-ice/gopot/access.log"),
		Lures:           luresEnv(),
		Galah:           env("GALAH", ""),
		GoPot:           env("GOPOT", ""),
		LureBan:         env("LURE_BAN", "true") != "false",
		AbuseKey:        env("ABUSEIPDB_KEY", ""),
		AbuseAuto:       env("ABUSEIPDB_AUTO", "false") == "true",
		AbuseDaily:      envInt("ABUSEIPDB_DAILY", 200),
		URLhausKey:      env("URLHAUS_KEY", ""),
		URLhausDaily:    envInt("URLHAUS_DAILY", 100),
		SpamhausKey:     env("SPAMHAUS_KEY", ""),
		NetcraftEmail:   env("NETCRAFT_EMAIL", ""),
		ReportToken:     env("REPORT_TOKEN", ""),
		ReadTokenHash:   env("READ_TOKEN_SHA256", ""),
		Siem:            siemFormat(env("SIEM_EXPORT", "")),
		Ports:           decoyPorts(),
		WebPort:         envInt("LURE_HTTP_PORT", 8088),
	}
	if cfg.SessionIdleMin < 1 {
		cfg.SessionIdleMin = 15
	}
	if cfg.ShellPort < 1 {
		cfg.ShellPort = 2223
	}
	if cfg.TelnetPort < 1 {
		cfg.TelnetPort = 23
	}
	if cfg.KickFile == "" {
		cfg.KickFile = filepath.Join(cfg.DataDir, "kick-request.json")
	}
	cfg.BreakerFile = filepath.Join(cfg.DataDir, "breaker-request.json")
	if cfg.OutMax < 256 {
		cfg.OutMax = 16 << 10
	}
	if cfg.SessionOutMax < cfg.OutMax {
		cfg.SessionOutMax = 512 << 10
	}
	return cfg
}

// ---------- state ----------

type Event struct {
	T       string   `json:"t"`
	Stage   int      `json:"stage"`
	IP      string   `json:"ip"`
	Msg     string   `json:"msg"`
	Kind    string   `json:"kind,omitempty"` // "report", "unban", "error": our actions, not attacks
	CC      string   `json:"cc"`
	Country string   `json:"country"`
	Decoy   string   `json:"decoy,omitempty"` // which decoy, what was done and on which port, when known (siem.go)
	Action  string   `json:"action,omitempty"`
	Port    int      `json:"port,omitempty"`
	Lat     *float64 `json:"lat"`
	Lon     *float64 `json:"lon"`
}

type Country struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

type Cmd struct {
	Cmd   string `json:"cmd"`
	Out   string `json:"out"`
	Trunc bool   `json:"trunc,omitempty"` // part of the output was dropped to save memory
	Host  string `json:"host,omitempty"`  // user@host when typed on a fake server behind the first
	Ice   string `json:"ice,omitempty"`   // what the dashboard says about it (quips.go)

	at   time.Time // when it was typed, and up to fullCmd bytes of it: for the tapes (braindance.go)
	full string
}

type State struct {
	URLInfo      map[string]*urlNote     `json:"urlInfo,omitempty"` // what is known of each download URL
	URLAuto      urlAuto                 `json:"urlAuto"`           // the lab's automatic check with URLhaus
	Seconds      float64                 `json:"seconds"`
	Bans         int                     `json:"bans"`
	AI           int                     `json:"ai"`
	Stages       [3]int                  `json:"stages"`
	Countries    map[string]*Country     `json:"countries"`
	Feed         []Event                 `json:"feed"`
	Replay       []Cmd                   `json:"replay"`
	Tapes        []Tape                  `json:"tapes,omitempty"` // braindance.go
	ReplayIP     string                  `json:"replayIp"`
	ReplayInfo   *ReplayInfo             `json:"replayInfo,omitempty"`
	Community    int                     `json:"community"`
	Game         *Game                   `json:"game,omitempty"`
	Profiles     map[string]*Profile     `json:"profiles,omitempty"`
	Species      map[string]*SpeciesStat `json:"species,omitempty"`
	Bosses       []BossFight             `json:"bosses,omitempty"`
	Wall         *Wall                   `json:"wall,omitempty"`
	LastWall     *Wall                   `json:"lastWall,omitempty"`
	Trophies     map[string]*Trophy      `json:"trophies,omitempty"`
	Decoys       map[string]*DecoyStat   `json:"decoys,omitempty"`
	MazePages    int                     `json:"mazePages,omitempty"`
	Reports      int                     `json:"reports,omitempty"`
	ReportDay    string                  `json:"reportDay,omitempty"`
	ReportsToday int                     `json:"reportsToday,omitempty"`
	Nets         map[string]*NetInfo     `json:"nets,omitempty"` // RDAP cache, per network
}

type Geo struct {
	CC   string   `json:"cc"`
	Name string   `json:"name"`
	Lat  *float64 `json:"lat"`
	Lon  *float64 `json:"lon"`
}

type session struct {
	ip       string
	client   string
	oneOff   bool // a single command sent without a shell (ssh host 'cmd')
	start    time.Time
	cmds     []Cmd
	outLen   int // bytes of command output kept, capped by SessionOutMax
	times    []time.Time
	boss     bool
	aiop     bool
	proto    string
	humanWhy []string
	nas      bool   // got onto a fake server behind the first (secondhost.go)
	at       string // user@host while there
}

type pending struct {
	ev Event
	at time.Time
}

type brain struct {
	rdapNext    time.Time // earliest next RDAP query
	rdapQueue   []string
	rdapQueued  map[string]bool
	netAsked    map[string]time.Time // addresses of the perimeter deck asked about (perimeter.go)
	rdapLater   []string             // this week's addresses without an owner, asked when nobody waits
	verifyDelay time.Duration        // 0: defaultVerifyDelay
	cfg         config
	hist        *history // the full event log (history.go)
	siem        *siemOut // the same for a SIEM, when it is on (siem.go)
	src         evSource // where the events being booked come from (siem.go)
	mu          sync.Mutex
	logins      logins // wrong dashboard passwords (login.go)
	S           State
	geo         map[string]Geo

	open     map[string]int
	sessions map[string]*session
	connAt   map[string]time.Time    // remote ip:port -> its login or last command (oneoff.go)
	direct   map[string]*directCount // one-command SSH sessions per IP (ssh host cmd)
	banned   map[string]bool
	listed   map[string]bool // the community blocklist, to count each address once
	pushed   map[string]bool
	pubKey   []byte // keys the public session ids; never saved

	pubLiveEvery   time.Duration // at most one public live update per this
	pubLiveAt      time.Time
	pubLivePending bool
	geoQueue       map[string]bool
	waiting        []pending

	allowIPs  map[string]bool
	allowNets []*net.IPNet
	selfIPs   func() []net.IP // the server's own addresses, never banned

	clients       map[chan []byte]bool
	floorsLast    string // what the open pages were told of the tower (floors.go)
	publicClients map[chan []byte]bool

	banMu    sync.Mutex
	banCache map[string]*banStat
	machine  *machine                    // the server itself (machine.go)
	tcpAt    time.Time                   // when /proc/net/tcp was last read
	tcpLive  map[netip.Addr]map[int]bool // established remote addrs by local port

	token          string
	tokenExp       time.Time
	started        bool
	tl             []tlPoint
	gameDirty      bool
	bestiaryDirty  bool
	decoysDirty    bool
	wallDirty      bool
	families       []*Family
	familiesJSON   string
	urlhausBusy    map[string]bool // being sent right now
	spamThreat     string          // Spamhaus's word for an attacking IP, asked once a day
	spamThreatAt   time.Time
	acctSeen       map[string]int64      // shell-accounts entries already folded in
	lab            labState              // what was never seen before (lab.go), in lab.json
	labUndone      *labDismissed         // the last dismissal, to undo it
	labRecount     bool                  // only counting who came back (labload.go)
	labMemo        map[string]labClosest // set while recounting
	labOpen        map[string]*labVisit  // visits still going on, by trap|ip
	adbAsked       map[string]*adbAsker  // who only asks questions on the fake ADB (adbcmd.go)
	labToks        map[string]map[string]bool
	labLogs        sync.Mutex // one reading of the logs at a time
	labDirty       bool
	cover          coverState // how well the disguise holds (cover.go), in cover.json
	coverOpen      map[string]*coverVisit
	coverDirty     bool
	canary         canaryState // stolen canary keys (canary.go), in canary.json
	canaryDirty    bool
	thread         threadState // passwords left for one visitor that came back (thread.go), in thread.json
	threadDirty    bool
	let            []*letEntry // who the fake shell let in (letin.go), in letin.json
	letDirty       bool
	threadConn     map[string]*threadUse     // shell connections whose last password was one of them
	city           *city                     // one building per attacker (city.go), in city.json
	ice            blackIce                  // the wall around the city (blackice.go)
	labBroken      bool                      // lab.json could not be read and was set aside
	brk            breaker                   // the owner's own attack program (breaker.go), in breaker.json
	shadow         *brain                    // where its visits go (breakershadow.go)
	brkBans        []brkBan                  // the bans it would have got
	brkAsk         *brkAsk                   // what CrowdSec was asked, not answered yet (breakerguard.go)
	brkFeed        []brkEvent                // what Icebreaker told us, for the page (breakerapi.go)
	brkResults     map[string]map[int]string // the worst answer of each trap and layer
	brkN, brkAsked int
	brkLast        brkReport
	brkSess        map[string]bool               // its open shell sessions
	banHook        func(ip, reason, trap string) // set on the shadow: say it, do not ban
	wk             *Week
	prevWk         *Week
	seen           Seen
	netLookup      func(ip string) *NetInfo // RDAP lookup; tests swap it
	research       map[string]bool          // research scanners already found: never banned
}

func newBrain(cfg config) *brain {
	b := &brain{
		cfg: cfg, geo: map[string]Geo{}, hist: newHistory(filepath.Join(cfg.DataDir, "events")),
		siem: newSiem(filepath.Join(cfg.DataDir, "siem"), cfg.Siem, cfg.NodeName),
		S:    State{Countries: map[string]*Country{}},
		open: map[string]int{}, sessions: map[string]*session{},
		banned: map[string]bool{}, pushed: map[string]bool{}, geoQueue: map[string]bool{},
		allowIPs: map[string]bool{}, clients: map[chan []byte]bool{}, publicClients: map[chan []byte]bool{},
		banCache: map[string]*banStat{},
	}
	b.pubLiveEvery = time.Second
	b.ice.rate = -1
	b.netLookup, b.research = b.netForBan, map[string]bool{}
	b.selfIPs = localIPs
	b.pubKey = make([]byte, 32)
	if _, err := crand.Read(b.pubKey); err != nil {
		panic(err)
	}
	readJSON(filepath.Join(cfg.DataDir, "state.json"), &b.S)
	readJSON(filepath.Join(cfg.DataDir, "geo.json"), &b.geo)
	for _, p := range b.S.Profiles {
		p.dropLabelPayloads()
	}
	b.dropSelf()
	b.quipStored()
	b.tlLoad()
	b.machine = newMachine("", cfg.DataDir)
	b.weekLoad()
	b.netsRepair()
	b.labLoad()
	b.coverLoad()
	b.canaryLoad()
	b.threadLoad()
	b.letLoad()
	b.cityLoad()
	b.brkLoad()
	readJSON(b.brkReportFile(), &b.brkLast)
	if b.S.Countries == nil {
		b.S.Countries = map[string]*Country{}
	}
	return b
}

func readJSON(p string, v any) {
	if data, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(data, v)
	}
}

func writeJSON(p string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err == nil {
		_ = os.Rename(tmp, p)
	}
}

func (b *brain) save() {
	b.mu.Lock()
	defer b.mu.Unlock()
	_ = os.MkdirAll(b.cfg.DataDir, 0o750)
	writeJSON(filepath.Join(b.cfg.DataDir, "state.json"), b.S)
	writeJSON(filepath.Join(b.cfg.DataDir, "geo.json"), b.geo)
	b.tlSave()
	b.machine.save()
	b.weekSave()
	b.labSave()
	b.coverSave()
	b.canarySave()
	b.threadSave()
	b.letSave()
	b.citySave(false)
	b.brkSave()
	b.brkLiveSave()
}

func (b *brain) nowOpen() int {
	n := 0
	for _, v := range b.open {
		n += v
	}
	return n
}

// ---------- SSE ----------

func fanout(set map[chan []byte]bool, kind string, data any) {
	if len(set) == 0 || data == nil {
		return
	}
	j, _ := json.Marshal(data)
	msg := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", kind, j))
	for c := range set {
		select {
		case c <- msg:
		default: // slow client: drop the message
		}
	}
}

// broadcast sends one payload to the private dashboard and another to the public page.
func (b *brain) broadcast(kind string, private, public any) {
	fanout(b.clients, kind, private)
	fanout(b.publicClients, kind, public)
}

// send derives the public payload: masked events, nothing from the fake shell's sessions.
func (b *brain) send(kind string, data any) {
	var pub any
	switch kind {
	case "ev":
		if m, ok := data.(map[string]any); ok {
			if ev, ok := m["ev"].(Event); ok && ev.Kind != "" {
				break // reports, unbans and errors are the operator's, not for the public page
			}
			c := map[string]any{}
			for k, v := range m {
				c[k] = v
			}
			if ev, ok := m["ev"].(Event); ok {
				c["ev"] = publicEvent(ev)
			}
			pub = c
		}
	case "tick", "game", "toast":
		pub = data
	}
	b.broadcast(kind, data, pub)
}

func (b *brain) counters() map[string]any {
	return map[string]any{"now": b.nowOpen(), "seconds": b.S.Seconds, "bans": b.S.Bans, "ai": b.S.AI, "community": b.S.Community}
}

// ---------- allowlist ----------

func (b *brain) refreshAllow() {
	ips := map[string]bool{}
	var nets []*net.IPNet
	for _, a := range b.cfg.Allow {
		if _, n, err := net.ParseCIDR(a); err == nil {
			nets = append(nets, n)
			continue
		}
		if ip := net.ParseIP(a); ip != nil {
			ips[ip.String()] = true
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, a) // dynamic DNS hostname
		cancel()
		if err != nil {
			log.Printf("allowlist: cannot resolve %s: %v", a, err)
			continue
		}
		for _, ad := range addrs {
			ips[ad.IP.String()] = true
		}
	}
	b.mu.Lock()
	b.allowIPs, b.allowNets = ips, nets
	b.mu.Unlock()
}

func (b *brain) allowed(ip string) bool {
	if b.allowIPs[ip] {
		return true
	}
	p := net.ParseIP(ip)
	for _, n := range b.allowNets {
		if p != nil && n.Contains(p) {
			return true
		}
	}
	return false
}

// ---------- events ----------

func clean(ip string) string {
	ip = strings.TrimPrefix(strings.Trim(ip, "[]"), "::ffff:")
	if net.ParseIP(ip) == nil {
		return ""
	}
	return ip
}

func cut(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// event must be called with b.mu held.
func (b *brain) event(stage int, ip, msg string) { b.eventK(stage, ip, msg, "") }

// eventK is event with a kind: "report", "unban" and "error" mark our own
// actions, so the feed can tell them apart from attacks (and they do not count
// in the stage bars). Must be called with b.mu held.
func (b *brain) eventK(stage int, ip, msg, kind string) {
	ip = clean(ip)
	if ip == "" {
		return
	}
	ev := Event{T: time.Now().UTC().Format(time.RFC3339), Stage: stage, IP: ip, Msg: msg, Kind: kind,
		Decoy: b.src.decoy, Action: b.src.action, Port: b.src.port}
	if b.cfg.Geo == "ip-api" {
		if _, ok := b.geo[ip]; !ok {
			b.geoQueue[ip] = true
			b.waiting = append(b.waiting, pending{ev, time.Now()})
			return
		}
	}
	b.emit(ev)
}

func (b *brain) emit(ev Event) {
	g, ok := b.geo[ev.IP]
	if !ok || g.CC == "" {
		g = Geo{CC: "??", Name: "Unknown"}
	}
	ev.CC, ev.Country, ev.Lat, ev.Lon = g.CC, g.Name, g.Lat, g.Lon
	if p := b.S.Profiles[ev.IP]; p != nil {
		if g.CC != "??" {
			p.CC, p.Country = g.CC, g.Name
		}
		if ev.Kind != "thread" && ev.Kind != "floor" { // the dossier has a part of its own for these, that a copied report leaves out
			p.beat(ev.T, ev.Msg)
		}
	}
	if ev.Kind == "" { // attacks only: reports, unbans and errors are ours
		b.tlRecord(ev)
		b.cityEvent(ev)
		b.S.Stages[ev.Stage-1]++
		c := b.S.Countries[ev.CC]
		if c == nil {
			c = &Country{Name: ev.Country}
			b.S.Countries[ev.CC] = c
		}
		c.N++
	}
	b.hist.add(ev)
	b.siem.add(ev)
	b.S.Feed = append([]Event{ev}, b.S.Feed...)
	if len(b.S.Feed) > 40 {
		b.S.Feed = b.S.Feed[:40]
	}
	out := b.counters()
	out["ev"] = ev
	b.send("ev", out)
	if ev.Kind == "" {
		b.gameEvent(ev)
	}
}

func (b *brain) flushWaiting(force bool) {
	keep := b.waiting[:0]
	for _, w := range b.waiting {
		_, known := b.geo[w.ev.IP]
		if known || b.cfg.Geo != "ip-api" || (force && time.Since(w.at) > 8*time.Second) {
			b.emit(w.ev)
		} else {
			keep = append(keep, w)
		}
	}
	b.waiting = keep
}

// ---------- geolocation (ip-api.com batch, max 15 requests/min) ----------

func (b *brain) geoTick() {
	b.mu.Lock()
	var batch []string
	for ip := range b.geoQueue {
		batch = append(batch, ip)
		delete(b.geoQueue, ip)
		if len(batch) == 100 {
			break
		}
	}
	b.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	body, _ := json.Marshal(batch)
	cl := http.Client{Timeout: 8 * time.Second}
	resp, err := cl.Post("http://ip-api.com/batch?fields=status,country,countryCode,lat,lon,query", "application/json", bytes.NewReader(body))
	var res []struct {
		Status, Country, CountryCode, Query string
		Lat, Lon                            float64
	}
	if err == nil {
		defer resp.Body.Close()
		err = json.NewDecoder(resp.Body).Decode(&res)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil {
		log.Printf("geo: %v", err)
		for _, ip := range batch {
			b.geoQueue[ip] = true
		}
	}
	for _, r := range res {
		if r.Status == "success" {
			lat, lon := r.Lat, r.Lon
			b.geo[r.Query] = Geo{CC: r.CountryCode, Name: r.Country, Lat: &lat, Lon: &lon}
		} else {
			b.geo[r.Query] = Geo{CC: "??", Name: "Unknown"}
		}
	}
	b.flushWaiting(true)
}

// ---------- log tailing ----------

type tailer struct {
	resolve func() string
	onLine  func(string)
	file    string
	pos     int64
	rest    string
	first   bool
}

func newTailer(resolve func() string, onLine func(string)) *tailer {
	return &tailer{resolve: resolve, onLine: onLine, first: true}
}

func (t *tailer) poll() {
	f := t.resolve()
	if f == "" {
		return
	}
	st, err := os.Stat(f)
	if err != nil {
		return
	}
	if f != t.file { // new file: start at its end the first time, from the top after a rotation
		if t.first {
			t.pos = st.Size()
		} else {
			t.pos = 0
		}
		t.file, t.rest, t.first = f, "", false
	}
	if st.Size() < t.pos { // truncated (copytruncate)
		t.pos = 0
	}
	if st.Size() == t.pos {
		return
	}
	fh, err := os.Open(f)
	if err != nil {
		return
	}
	defer fh.Close()
	if _, err := fh.Seek(t.pos, io.SeekStart); err != nil {
		return
	}
	data, _ := io.ReadAll(io.LimitReader(fh, 4<<20))
	t.pos += int64(len(data))
	lines := strings.Split(t.rest+string(data), "\n")
	t.rest = lines[len(lines)-1]
	for _, l := range lines[:len(lines)-1] {
		if strings.TrimSpace(l) != "" {
			t.onLine(l)
		}
	}
}

var (
	reAccept = regexp.MustCompile(`ACCEPT host=(\S+) port=\d+`)
	reClose  = regexp.MustCompile(`CLOSE host=(\S+) port=\d+ time=([\d.]+)`)
	reVisit  = regexp.MustCompile(`visit=(\d+) interval=(\S+)`)
)

func fmtDur(s float64) string {
	if s >= 3600 {
		return fmt.Sprintf("%.1f h", s/3600)
	}
	return fmt.Sprintf("%d min", int(s/60+0.5))
}

// the tarpit's log: tarpit.log (ATLAS//ICE tarpit), or the newest endlessh-go glog INFO file
func (b *brain) newestTarpitLog() string {
	if p := filepath.Join(b.cfg.EndlesshDir, "tarpit.log"); fileExists(p) {
		return p
	}
	ents, err := os.ReadDir(b.cfg.EndlesshDir)
	if err != nil {
		return ""
	}
	type fi struct {
		p string
		t time.Time
	}
	var fs []fi
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.Contains(e.Name(), ".log.INFO.") {
			continue
		}
		if info, err := e.Info(); err == nil {
			fs = append(fs, fi{filepath.Join(b.cfg.EndlesshDir, e.Name()), info.ModTime()})
		}
	}
	if len(fs) == 0 {
		return ""
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].t.After(fs[j].t) })
	return fs[0].p
}

func (b *brain) onTarpit(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m := reAccept.FindStringSubmatch(line); m != nil {
		ip := clean(m[1])
		defer b.muteWeek(ip)()
		defer b.from("tarpit", "connect")()
		b.open[ip]++
		b.wk.Conns++
		b.wk.hit("tarpit", ip, 0)
		b.cityKnock(ip, "tarpit")
		b.gameTrapped()
		b.bestTrapped(ip)
		msg := "trapped in the fake SSH banner"
		if v := reVisit.FindStringSubmatch(line); v != nil && v[1] != "1" {
			msg = fmt.Sprintf("back for visit %s: quicksand, a line every %s", v[1], v[2])
			b.gameQuicksand()
		}
		b.event(1, ip, msg)
		return
	}
	if m := reClose.FindStringSubmatch(line); m != nil {
		ip := clean(m[1])
		defer b.muteWeek(ip)()
		defer b.from("tarpit", "disconnect")()
		sec, _ := strconv.ParseFloat(m[2], 64)
		if b.open[ip] > 1 {
			b.open[ip]--
		} else {
			delete(b.open, ip)
		}
		b.S.Seconds += sec
		b.wk.trap("tarpit").Seconds += sec
		b.wk.Seconds += sec
		b.gameTarpitClosed(sec)
		b.gameStolen("tarpit", sec)
		b.bestTarpitClosed(ip, sec)
		if sec >= 60 {
			b.event(1, ip, "broke free after "+fmtDur(sec))
		} else {
			b.send("tick", b.counters())
		}
	}
}

type directCount struct {
	n      int
	first  time.Time
	last   time.Time
	cmds   []Cmd // shown live until the IP goes quiet (live.go)
	outLen int   // bytes of command output kept, capped by SessionOutMax
	client string
	nas    bool // one of them ran on the second fake server
}

// directCommand counts a command sent without a shell (ssh host 'cmd'): scanners send
// each one on its own connection, so the per-session count never reaches the ban
// threshold. Counted per IP; forgotten after an hour of quiet. Call with b.mu held.
func (b *brain) directCommand(ip, cmd, out, proto string, nas bool) {
	b.wk.cmd(cmd)
	if b.direct == nil {
		b.direct = map[string]*directCount{}
	}
	now := time.Now()
	d := b.direct[ip]
	if d == nil || now.Sub(d.last) > time.Hour {
		if len(b.direct) >= 5000 {
			for k, v := range b.direct {
				if now.Sub(v.last) > time.Hour {
					delete(b.direct, k)
				}
			}
		}
		d = &directCount{}
		b.direct[ip] = d
	}
	if len(d.cmds) == 0 {
		d.first = now
	}
	c := Cmd{Cmd: cut(cmd, 200), at: now, full: cut(cmd, fullCmd)}
	c.Out, c.Trunc = b.keepOut(out, &d.outLen)
	c.Ice = b.quip(cmd, out, d.cmds)
	d.cmds = append(lastN(d.cmds, liveCmds-1), c)
	d.n++
	d.last = now
	d.nas = d.nas || nas
	if d.n == b.banAfter(ip) {
		go b.banTrap(ip, fmt.Sprintf("%d direct commands to the fake shell", d.n), proto)
	}
}

func (b *brain) onShell(line string) {
	var j struct {
		Event struct {
			Protocol, SourceIp, Status, ID, User, Password, Command, CommandOutput, Client string
			RemoteAddr, DateTime                                                           string
			Metadata                                                                       map[string]string
		} `json:"event"`
	}
	if json.Unmarshal([]byte(line), &j) != nil {
		return
	}
	e := j.Event
	ip := clean(e.SourceIp)
	if e.Protocol == "MCP" {
		if ip != "" && e.Command != "" {
			b.mu.Lock()
			b.rollDay(time.Now())
			restore := b.muteWeek(ip)
			b.wk.hit("mcp", ip, 0)
			b.cityKnock(ip, "mcp")
			from := b.from("mcp", "call")
			b.onMCP(ip, e.Command)
			from()
			restore()
			b.mu.Unlock()
		}
		return
	}
	if e.Protocol != "SSH" && e.Protocol != "TELNET" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.muteWeek(ip)()
	action := map[string]string{"Stateless": "login", "Start": "session", "Interaction": "command"}[e.Status]
	if e.Command != "" {
		action = "command"
	}
	defer b.from(strings.ToLower(e.Protocol), action)()
	if e.Protocol == "SSH" && e.Command != "" && !b.allowed(ip) {
		b.coverCmd(time.Now(), ip, shellHost(e.Metadata["host"]), e.Command, e.CommandOutput)
		b.canaryShell(time.Now(), ip, e.Command, e.CommandOutput)
	}
	if e.Command != "" && (e.Status == "Start" || e.Status == "Interaction") {
		b.letTyped(ip, e.RemoteAddr)
	}
	switch e.Status {
	case "Stateless":
		if e.User != "" {
			b.bestLogin(ip, e.User, e.Password, e.Client)
			if e.Protocol == "SSH" && !b.allowed(ip) {
				b.coverLogin(time.Now(), ip, e.Password)
			}
			if e.Protocol == "TELNET" {
				b.profile(ip).Tags["iot"] = true
			}
			b.wk.login(e.User, e.Password)
			b.connSeen(e.RemoteAddr, e.DateTime)
			b.letLogin(time.Now(), strings.ToLower(e.Protocol), ip, e.RemoteAddr, e.User, e.Password, e.Metadata["admitted"])
			b.event(2, ip, fmt.Sprintf("tries login %s / %s", cut(e.User, 20), cut(e.Password, 20)))
		}
	case "Start":
		b.S.AI++
		opened := "session opened (" + cut(e.User, 30) + " / " + cut(e.Password, 30) + ")"
		if e.Command != "" {
			opened = "direct command: " + e.Command
		}
		b.decoy(strings.ToLower(e.Protocol), true, 0, ip, opened)
		s := &session{ip: ip, client: e.Client, start: time.Now(), oneOff: e.Command != "", proto: strings.ToLower(e.Protocol)}
		if !s.oneOff {
			b.sessions[e.ID] = s
		}
		b.wk.Sessions++
		b.wk.hit(strings.ToLower(e.Protocol), ip, 0)
		if e.Protocol == "SSH" {
			b.floorSeen(ip, 1, time.Now())
		}
		if reHumanClient.MatchString(e.Client) {
			b.markHuman(s, "interactive SSH client ("+cut(e.Client, 40)+")")
		}
		if e.Command != "" {
			b.labSee(time.Now(), s.proto, ip, e.Command)
			b.eventK(2, ip, "direct command: "+cut(e.Command, 90), shellKind("", e.Command))
			b.directCommand(ip, e.Command, e.CommandOutput, strings.ToLower(e.Protocol), e.Metadata["reached"] != "")
			b.bestCommand(ip, e.Command, false)
			b.seeURLs(s.proto, ip, e.Command)
			b.shellFacts(ip, e.Metadata)
			b.sampleHosts(e.Command)
			b.oneOffDone(s.proto, e.Command, e.RemoteAddr, e.DateTime)
			if e.Client != "" {
				b.direct[ip].client = e.Client
			}
		} else {
			if e.Protocol == "TELNET" {
				b.event(2, ip, "logged into the fake router (Telnet)")
			} else {
				b.event(2, ip, "got into the fake shell")
			}
		}
		b.sendLive()
	case "Interaction":
		s := b.sessions[e.ID]
		if s == nil {
			s = &session{ip: ip, start: time.Now(), proto: strings.ToLower(e.Protocol)}
			b.sessions[e.ID] = s
		}
		b.labSee(time.Now(), strings.ToLower(e.Protocol), ip, e.Command)
		c := Cmd{Cmd: cut(e.Command, 200), Host: shellHost(e.Metadata["host"]), at: time.Now(), full: cut(e.Command, fullCmd)}
		s.nas, s.at = s.nas || e.Metadata["reached"] != "", shellHost(e.Metadata["at"])
		if e.Protocol == "SSH" {
			b.floorSeen(ip, floorOf(s.at), time.Now())
		}
		c.Out, c.Trunc = b.keepOut(e.CommandOutput, &s.outLen)
		c.Ice = b.quip(e.Command, e.CommandOutput, s.cmds)
		s.cmds = append(s.cmds, c)
		b.decoy(strings.ToLower(e.Protocol), false, 0, ip, "")
		s.times = append(s.times, time.Now())
		b.gameCommand(e.Command, e.CommandOutput)
		b.wk.cmd(e.Command)
		b.sampleHosts(e.Command)
		b.bestCommand(ip, e.Command, reInjection.MatchString(e.Command) && refused(e.CommandOutput))
		b.seeURLs(strings.ToLower(e.Protocol), ip, e.Command)
		b.shellFacts(ip, e.Metadata)
		b.checkAIOperator(s, e.Command)
		b.checkBoss(s)
		if s.boss {
			b.addXP("shell", 5) // boss fights are worth double
		}
		prompt := "$ "
		if e.Protocol == "TELNET" {
			prompt = "router# "
		} else if c.Host != "" {
			prompt = c.Host + "$ "
		}
		b.eventK(2, ip, prompt+cut(e.Command, 90), shellKind(c.Host, e.Command))
		b.sendLive()
		if len(s.cmds) >= b.banAfter(ip) {
			go b.banTrap(ip, fmt.Sprintf("%d commands in the fake shell", len(s.cmds)), strings.ToLower(e.Protocol))
		}
	case "End":
		b.endSession(e.ID, "end")
		b.sendLive()
	}
}

// ---------- CrowdSec ----------

func (b *brain) lapi(method, path string, body any, hdr map[string]string) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, b.cfg.CSURL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("user-agent", "atlas-ice-brain/"+version)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	cl := http.Client{Timeout: 20 * time.Second}
	return cl.Do(req)
}

func (b *brain) login() (string, error) {
	b.mu.Lock()
	if b.token != "" && time.Until(b.tokenExp) > time.Minute {
		t := b.token
		b.mu.Unlock()
		return t, nil
	}
	b.mu.Unlock()
	resp, err := b.lapi("POST", "/v1/watchers/login", map[string]any{
		"machine_id": b.cfg.CSMachineID, "password": b.cfg.CSMachinePW, "scenarios": []string{"atlas-ice/honeypot-ban"},
	}, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("LAPI login %d: %s", resp.StatusCode, msg)
	}
	var j struct{ Token, Expire string }
	if err := json.NewDecoder(resp.Body).Decode(&j); err != nil {
		return "", err
	}
	exp, err := time.Parse(time.RFC3339, j.Expire)
	if err != nil {
		exp = time.Now().Add(30 * time.Minute)
	}
	b.mu.Lock()
	b.token, b.tokenExp = j.Token, exp
	b.mu.Unlock()
	return j.Token, nil
}

func (b *brain) ban(ip, reason string) { b.banTrap(ip, reason, "") }

// banTrap bans ip and, the first time only, counts the ban for the weekly report
// (on trap, when known).
func (b *brain) banTrap(ip, reason, trap string) {
	if b.banHook != nil {
		b.banHook(ip, reason, trap)
		return
	}
	if b.isSelf(ip) {
		log.Printf("ban skipped: %s is this server (%s)", ip, reason)
		return
	}
	if isCloudflare(ip) {
		log.Printf("ban skipped: %s is Cloudflare, a ban would cut off its other visitors (%s)", ip, reason)
		return
	}
	b.mu.Lock()
	if ip == "" || b.pushed[ip] || b.allowed(ip) || b.research[ip] || b.brkLinked(ip, time.Now()) {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()
	// research scanners (Shadowserver, Censys…) map the internet for its owners'
	// benefit: no ban, no AbuseIPDB report. The RDAP lookup may wait a few seconds.
	if who := researchNet(b.netLookup(ip)); who != "" {
		b.mu.Lock()
		if !b.research[ip] {
			b.research[ip] = true
			log.Printf("ban skipped: %s is a research scanner (%s)", ip, who)
		}
		b.mu.Unlock()
		return
	}
	b.mu.Lock()
	if b.pushed[ip] || b.brkLinked(ip, time.Now()) { // both can happen during the lookup
		b.mu.Unlock()
		return
	}
	b.pushed[ip] = true
	b.wk.Bans++
	b.wk.trapBan(trap)
	b.mu.Unlock()
	if b.cfg.CSMachinePW == "" {
		log.Printf("ban skipped (no CS_MACHINE_PASSWORD): %s", ip)
		return
	}
	if err := b.pushAlert(ip, reason, "atlas-ice/honeypot-ban", b.cfg.BanDuration); err != nil {
		log.Printf("ban %s failed: %v", ip, err)
		b.mu.Lock()
		delete(b.pushed, ip)
		b.mu.Unlock()
		return
	}
	log.Printf("ban sent: %s (%s)", ip, reason)
	b.afterBan(ip, trap)
	if b.cfg.AbuseAuto && b.cfg.AbuseKey != "" {
		if _, err := b.report(ip, true); err != nil {
			log.Printf("auto report %s: %v", ip, err)
		}
	}
}

const banMsg = "banned on every port"

func (b *brain) pollDecisions() {
	if b.cfg.CSBouncerKey == "" {
		return
	}
	b.mu.Lock()
	startup := !b.started
	b.mu.Unlock()
	resp, err := b.lapi("GET", fmt.Sprintf("/v1/decisions/stream?startup=%t", startup), nil, map[string]string{"x-api-key": b.cfg.CSBouncerKey})
	if err != nil {
		log.Printf("decisions: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Printf("decisions: HTTP %d", resp.StatusCode)
		return
	}
	type dec struct{ Value, Scope, Origin, Scenario string }
	var j struct {
		New     []dec `json:"new"`
		Deleted []dec `json:"deleted"`
	}
	if err := json.NewDecoder(bufio.NewReader(resp.Body)).Decode(&j); err != nil {
		log.Printf("decisions: %v", err)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	local := func(d dec) bool { return d.Origin == "crowdsec" || d.Origin == "cscli" }
	if startup {
		// the startup stream lists every active decision, the community blocklist
		// included: it replaces the count saved by the last run
		b.listed = map[string]bool{}
	}
	// a renewed list comes whole as new while its old entries expire: the drops go first
	for _, d := range j.Deleted {
		if !local(d) {
			delete(b.listed, d.Value)
		}
	}
	for _, d := range j.New {
		if !local(d) {
			b.listed[d.Value] = true
			continue
		}
		if d.Scope != "Ip" || b.banned[d.Value] {
			continue
		}
		b.banned[d.Value] = true
		if startup {
			continue
		}
		b.S.Bans++
		b.gameBan()
		msg := banMsg
		if !strings.HasPrefix(d.Scenario, "atlas-ice/") {
			msg = "banned by CrowdSec (" + cut(d.Scenario, 40) + ")"
		}
		from := b.from("", "ban")
		b.event(3, d.Value, msg)
		from()
		b.requestKick(d.Value)
		b.closeSessionsOf(d.Value)
		b.banMu.Lock()
		delete(b.banCache, d.Value)
		b.banMu.Unlock()
	}
	for _, d := range j.Deleted {
		if local(d) {
			delete(b.banned, d.Value)
			delete(b.pushed, d.Value) // ban expired: the brain may ban this IP again
			b.banMu.Lock()
			delete(b.banCache, d.Value)
			b.banMu.Unlock()
		}
	}
	b.S.Community = len(b.listed)
	if startup {
		if len(b.banned) > b.S.Bans {
			b.S.Bans = len(b.banned)
		}
		b.started = true
		b.send("tick", b.counters())
	}
}

// ---------- HTTP ----------

func (b *brain) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok %s\n", version)
	})
	auth := b.auth
	state := func(public bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b.mu.Lock()
			out := map[string]any{
				"seconds": b.S.Seconds, "bans": b.S.Bans, "ai": b.S.AI, "stages": b.S.Stages,
				"countries": b.S.Countries, "community": b.S.Community, "now": b.nowOpen(), "version": version,
				"game": b.gameFor(public), "bestiary": b.bestiaryView(public), "walls": b.wallsView(public), "public": public,
				"decoys": b.decoysView(), "armed": armedTraps(b.cfg), "families": familiesView(b.families, public),
				"home": map[string]any{"lat": b.cfg.HomeLat, "lon": b.cfg.HomeLon, "name": b.cfg.NodeName},
			}
			if public {
				feed := []Event{}
				for _, ev := range b.S.Feed {
					if ev.Kind != "" {
						continue // the operator's own actions stay private
					}
					feed = append(feed, publicEvent(ev))
				}
				out["feed"] = feed
				out["live"], out["replay"], out["replayInfo"] = b.publicLiveView(), b.publicReplay(), b.replayInfoView(true)
				if b.S.ReplayIP != "" {
					out["replayIp"] = maskIP(b.S.ReplayIP)
				}
			} else {
				out["feed"], out["replay"], out["replayIp"], out["bosses"] = b.S.Feed, b.S.Replay, b.S.ReplayIP, b.S.Bosses
				out["replayInfo"], out["live"] = b.replayInfoView(false), b.liveView()
			}
			j, _ := json.Marshal(out)
			b.mu.Unlock()
			w.Header().Set("content-type", "application/json")
			w.Header().Set("cache-control", "no-store")
			w.Write(j)
		}
	}
	mux.HandleFunc("/api/state", auth(state(false)))
	mux.HandleFunc("/api/history", auth(b.historyAPI))
	mux.HandleFunc("/api/history/export", auth(b.exportAPI))
	mux.HandleFunc("/api/settings", auth(b.settingsAPI))
	mux.HandleFunc("/api/decoy", auth(b.decoyAPI))
	b.intelRoutes(mux, auth)
	b.weeklyRoutes(mux, auth)
	b.bridgeRoutes(mux)
	mux.HandleFunc("/api/machine", auth(b.machineAPI))     // no public twin, on purpose
	mux.HandleFunc("/api/perimeter", auth(b.perimeterAPI)) // nor for this one
	mux.HandleFunc("/api/cover", auth(b.coverAPI))         // least of all here: it says where the disguise is thin
	mux.HandleFunc("/api/cover/briefing", auth(b.coverBriefAPI))
	b.breakerRoutes(mux, auth)                               // the owner's own test: private
	mux.HandleFunc("/api/braindance", auth(b.braindanceAPI)) // it names our baits: private too
	b.labRoutes(mux, auth)
	b.canaryRoutes(mux, auth)
	mux.HandleFunc("/api/events", auth(b.stream(false)))
	publicOn := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !b.cfg.Public {
				http.NotFound(w, r)
				return
			}
			h(w, r)
		}
	}
	timelapse := func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		j, _ := json.Marshal(b.tlView())
		b.mu.Unlock()
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.Write(j)
	}
	mux.HandleFunc("/api/timelapse", auth(timelapse))
	mux.HandleFunc("/public/api/timelapse", publicOn(timelapse))
	mux.HandleFunc("/api/city", auth(b.cityAPI(false)))
	mux.HandleFunc("/public/api/city", publicOn(b.cityAPI(true)))
	mux.HandleFunc("/public/api/state", publicOn(state(true)))
	mux.HandleFunc("/public/api/events", publicOn(b.stream(true)))
	pubIndex, pubCharts, pubCity := servePage(indexHTML, true), servePage(chartsHTML, true), servePage(cityHTML, true)
	privCity, privBrain, privBreaker := servePage(cityHTML, false), servePage(braindanceHTML, false), servePage(breakerHTML, false)
	privIndex, privCharts, privLab := servePage(indexHTML, false), servePage(chartsHTML, false), servePage(labHTML, false)
	privMachine, privPerimeter, privCover := servePage(machineHTML, false), servePage(perimeterHTML, false), servePage(coverHTML, false)
	mux.HandleFunc("/globe/", auth(globeDots))
	mux.HandleFunc("/public/globe/", publicOn(globeDots))
	mux.HandleFunc("/public/", publicOn(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/public/charts" || r.URL.Path == "/public/charts.html" {
			pubCharts(w, r)
			return
		}
		if r.URL.Path == "/public/city" || r.URL.Path == "/public/city.html" {
			pubCity(w, r)
			return
		}
		if r.URL.Path != "/public/" && r.URL.Path != "/public/index.html" {
			http.NotFound(w, r)
			return
		}
		pubIndex(w, r)
	}))
	mux.HandleFunc("/", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/charts" || r.URL.Path == "/charts.html" {
			privCharts(w, r)
			return
		}
		if r.URL.Path == "/city" || r.URL.Path == "/city.html" {
			privCity(w, r)
			return
		}
		if r.URL.Path == "/braindance" || r.URL.Path == "/braindance.html" {
			privBrain(w, r)
			return
		}
		if r.URL.Path == "/icebreaker" || r.URL.Path == "/icebreaker.html" {
			privBreaker(w, r)
			return
		}
		if r.URL.Path == "/machine" || r.URL.Path == "/machine.html" {
			privMachine(w, r)
			return
		}
		if r.URL.Path == "/perimeter" || r.URL.Path == "/perimeter.html" {
			privPerimeter(w, r)
			return
		}
		if r.URL.Path == "/cover" || r.URL.Path == "/cover.html" {
			privCover(w, r)
			return
		}
		if r.URL.Path == "/lab" || r.URL.Path == "/lab.html" {
			privLab(w, r)
			return
		}
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		privIndex(w, r)
	}))
	return safeHeaders(mux)
}

func (b *brain) stream(public bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", 500)
			return
		}
		h := w.Header()
		h.Set("content-type", "text/event-stream")
		h.Set("cache-control", "no-store")
		h.Set("x-accel-buffering", "no")
		ch := make(chan []byte, 64)
		set := b.clients
		if public {
			set = b.publicClients
		}
		b.mu.Lock()
		if public && len(set) >= 300 {
			b.mu.Unlock()
			http.Error(w, "too many viewers, try again later", http.StatusServiceUnavailable)
			return
		}
		set[ch] = true
		b.mu.Unlock()
		defer func() { b.mu.Lock(); delete(set, ch); b.mu.Unlock() }()
		io.WriteString(w, "retry: 3000\n\n")
		fl.Flush()
		ping := time.NewTicker(20 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case m := <-ch:
				w.Write(m)
				fl.Flush()
			case <-ping.C:
				io.WriteString(w, ": ping\n\n")
				fl.Flush()
			}
		}
	}
}

func every(d time.Duration, f func()) {
	go func() {
		for range time.Tick(d) {
			f()
		}
	}()
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println(version)
		return
	}
	log.SetFlags(0)
	hideFromOthers()
	cfg := loadConfig()
	b := newBrain(cfg)

	b.refreshAllow()
	every(5*time.Minute, b.refreshAllow)
	go b.oldURLs()

	b.labBackfill(cfg.BeelzebubLog, cfg.LuresLog)
	b.coverBackfill(cfg.BeelzebubLog)
	b.canaryBackfill(cfg.BeelzebubLog, cfg.LuresLog)
	b.cityBackfill()

	read := b.readers()
	tTarpit := newTailer(b.newestTarpitLog, read["tarpit"])
	tShell := newTailer(func() string { return cfg.BeelzebubLog }, read["shell"])
	tLures := newTailer(func() string { return cfg.LuresLog }, read["lures"])
	tGalah := newTailer(func() string { return cfg.GalahLog }, read["galah"])
	tGoPot := newTailer(func() string { return cfg.GoPotLog }, read["gopot"])
	every(time.Second, func() {
		tTarpit.poll()
		tShell.poll()
		tLures.poll()
		tGalah.poll()
		tGoPot.poll()
		b.mu.Lock()
		b.flushWaiting(false)
		if b.gameDirty {
			b.gameDirty = false
			b.broadcast("game", b.gameFor(false), b.gameFor(true))
		}
		if b.bestiaryDirty {
			b.bestiaryDirty = false
			b.broadcast("bestiary", b.bestiaryView(false), b.bestiaryView(true))
		}
		if b.decoysDirty {
			b.decoysDirty = false
			b.broadcast("decoys", b.decoysView(), b.decoysView())
		}
		if b.wallDirty {
			b.wallDirty = false
			b.broadcast("wall", b.wallsView(false), b.wallsView(true))
		}
		b.brkTick(time.Now())
		b.iceTick(time.Now())
		b.weatherTick(time.Now())
		b.floorsTick(time.Now())
		b.mu.Unlock()
	})
	every(4500*time.Millisecond, b.geoTick)
	go b.pollDecisions()
	every(10*time.Second, b.pollDecisions)
	every(5*time.Second, b.rdapTick)
	every(time.Minute, func() { b.downTick(context.Background(), time.Now()) })
	every(30*time.Second, b.save)
	b.machine.tick(time.Now())
	every(machineStep, func() { b.machine.tick(time.Now()) })
	every(10*time.Second, b.shellAccountsTick)
	b.hist.prune(time.Now())
	b.siem.prune(time.Now())
	every(time.Hour, func() { b.hist.prune(time.Now()); b.siem.prune(time.Now()) })
	every(30*time.Second, func() {
		b.mu.Lock()
		b.weekTick(time.Now().UTC())
		b.mu.Unlock()
	})
	b.familiesTick()
	every(30*time.Second, b.familiesTick)
	every(15*time.Second, func() {
		b.mu.Lock()
		b.liveTick(time.Now())
		b.sweepSessions(time.Now())
		b.labTick(time.Now())
		b.mu.Unlock()
	})

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-sig; b.save(); b.mu.Lock(); b.citySave(true); os.Exit(0) }()

	srv := &http.Server{Handler: b.routes(), ReadHeaderTimeout: 10 * time.Second}
	ln, err := listenDash(cfg)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("ATLAS//ICE brain %s listening on %s", version, ln.Addr())
	log.Fatal(srv.Serve(ln))
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
