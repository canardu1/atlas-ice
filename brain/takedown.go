package main

// Takedowns: every address attackers download from, from the day it was found to
// the day URLhaus saw it offline. The operator sends the reports; the brain asks
// URLhaus what it knows right before each one, and follows what was reported.
//
// Nothing here opens those addresses. What is online or offline is URLhaus's
// word, not ours.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	downFresh  = 48 * time.Hour // URLhaus takes only what still works
	downPerDay = 30             // automatic questions in a day
	downAgain  = 24 * time.Hour // between two automatic questions on one report
	downRetry  = time.Hour      // after URLhaus did not answer
	downCmdMax = 4000           // characters of the command kept with an address
	downShown  = 200            // addresses sent to the page
)

// urlHost is who hosts the file: not the attacker, who only passed the address on.
type urlHost struct {
	IP    string `json:"ip"`
	Name  string `json:"name"`
	Abuse string `json:"abuse"`
	At    string `json:"at"`
}

// urlAuto is the automatic check: off until the operator turns it on.
type urlAuto struct {
	On   bool   `json:"on"`
	Day  string `json:"day,omitempty"`
	Used int    `json:"used,omitempty"`
}

// downLayer is what one layer of encoding was hiding.
type downLayer struct {
	How  string `json:"how"`
	Text string `json:"text"`
}

// downView is one address as the lab shows it.
type downView struct {
	URL       string            `json:"url"`
	State     string            `json:"state"`
	Kind      string            `json:"kind"` // box, site, shared or odd
	Attackers int               `json:"attackers"`
	Traps     []string          `json:"traps"`
	Run       bool              `json:"run"`
	Hidden    bool              `json:"hidden"`
	Cmd       string            `json:"cmd"`
	Layers    []downLayer       `json:"layers"`
	Locked    bool              `json:"locked"` // encoded, and not opened yet
	First     string            `json:"first"`
	Used      string            `json:"used"`
	Checked   string            `json:"checked,omitempty"`
	Tried     string            `json:"tried,omitempty"` // the last question, when it got no answer
	Listed    string            `json:"listed,omitempty"`
	Malware   string            `json:"malware,omitempty"`
	Larted    bool              `json:"larted"` // URLhaus says the provider was told
	Sent      string            `json:"sent,omitempty"`
	Told      map[string]string `json:"told,omitempty"`
	Reported  string            `json:"reported,omitempty"`
	Nudge     string            `json:"nudge,omitempty"` // the last mail
	Off       string            `json:"off,omitempty"`   // last seen online
	After     bool              `json:"after"`           // it still worked when it was reported
	CanSend   bool              `json:"canSend"`
	Host      *urlHost          `json:"host,omitempty"`
	Bounty    []downPart        `json:"bounty"`
	Worth     int               `json:"worth"`   // its sum
	Paid      bool              `json:"paid"`    // the bounty was given
	Fresh     bool              `json:"fresh"`   // and the operator has not watched it yet
	Decided   int               `json:"decided"` // XP for reporting it or setting it aside
	Shots     []downShot        `json:"shots"`   // the three services
	Reason    string            `json:"reason"`  // what Spamhaus and Netcraft are told
}

type downStats struct {
	Waiting  int `json:"waiting"`
	New      int `json:"new"`
	Reported int `json:"reported"`
	Up       int `json:"up"`
	Down     int `json:"down"` // after the report
	Old      int `json:"old"`
	Gone     int `json:"gone"`
	Covered  int `json:"covered"`
	Skipped  int `json:"skipped"`
	Won      int `json:"won"`  // XP, all time
	Play     int `json:"play"` // XP of the bounties locked in
}

// reported is when the operator first told somebody, "" for never.
func (n *urlNote) reported() string {
	at := n.Sent
	for _, t := range n.Told {
		if at == "" || t < at {
			at = t
		}
	}
	for _, s := range n.Shots {
		if !s.Already && (at == "" || s.At < at) {
			at = s.At
		}
	}
	return at
}

// fresh tells whether an attacker used it lately enough to be sent.
func (n *urlNote) fresh(now time.Time) bool {
	t, err := time.Parse(time.RFC3339, n.Used)
	return err == nil && now.Sub(t) <= downFresh
}

func (n *urlNote) state(now time.Time) string {
	if n.reported() != "" {
		switch n.Listed {
		case "":
			return "sent"
		case "online":
			return "up"
		case "offline":
			return "down"
		}
		return "unknown"
	}
	switch {
	case n.Skip != "":
		return "skip"
	case n.Listed == "offline" && n.Used > n.Checked && n.fresh(now):
		return "wait" // used again since
	case n.Listed == "offline":
		return "gone"
	case n.Listed == "online" && n.Larted:
		return "covered"
	case n.Listed == "online":
		return "known"
	case n.Listed != "":
		return "unsure"
	case !n.fresh(now):
		return "old"
	case n.Checked == "" || n.Tried > n.Checked:
		return "wait"
	}
	return "new"
}

// offAt is when a reported address was last seen online, and whether that was
// after the report: one that never worked since is no success.
func (n *urlNote) offAt() (string, bool) {
	at := max(n.LastOn, n.Up)
	return at, at != "" && at >= n.reported()
}

var reDownSite = regexp.MustCompile(`(?i)/(?:wp-content|wp-includes|wp-admin|uploads?|images?|img|modules|components|templates?|themes|plugins|vendor|assets|css|js|media)/`)

// downKind guesses what stands behind an address. "site" is only a guess: a file
// in a folder websites use, on a host with a name.
func downKind(u string) string {
	pu, err := url.Parse(u)
	if err != nil {
		return "odd"
	}
	host := strings.ToLower(pu.Hostname())
	switch {
	case net.ParseIP(host) != nil:
		return "box"
	case urlKnownSite(host):
		return "shared"
	case reDownSite.MatchString(pu.Path):
		return "site"
	}
	return "odd"
}

// downCmd is the command kept with an address, passwords masked. A long one is
// cut to the part around the address; an encoded one that is too long is left out.
func downCmd(text, u string) string {
	if len(text) > downCmdMax {
		at := strings.Index(text, u)
		if at < 0 {
			return ""
		}
		from, to := max(0, at-downCmdMax/4), min(len(text), at+len(u)+downCmdMax/4)
		if i := strings.IndexAny(text[from:at], ";\n"); from > 0 && i >= 0 {
			from += i + 1
		}
		text = strings.ToValidUTF8(text[from:to], "")
	}
	return strings.TrimSpace(strings.Join(labMask(strings.Split(text, "\n")), "\n"))
}

// downLayers opens a command one layer at a time until the address shows. nil
// when it is in plain sight, or cannot be reached.
func downLayers(cmd, u string) []downLayer {
	if cmd == "" || strings.Contains(cmd, u) {
		return nil
	}
	made := 0
	var walk func(in []byte, how []string, around string, deep int) []downLayer
	walk = func(in []byte, how []string, around string, deep int) []downLayer {
		type try struct {
			in  []byte
			how string
		}
		var todo []try
		switch {
		case bytes.HasPrefix(in, []byte{0x1f, 0x8b}):
			todo = append(todo, try{in, "gzip"})
		default:
			if reLabHexEsc.Match(in) {
				todo = append(todo, try{in, "hex"})
			}
			if reLabURLEsc.Match(in) {
				todo = append(todo, try{in, "url"})
			}
			for _, run := range reLabB64ish.FindAll(in, 64) {
				if labEncoded(string(run)) {
					todo = append(todo, try{run, "hex"}, try{run, "base64"})
				}
			}
		}
		for _, t := range todo {
			if made++; made > 128 || deep >= labLayersMax {
				return nil
			}
			out, err := labPeel(t.in, t.how)
			if err != nil {
				continue
			}
			h := append(slices.Clone(how), t.how)
			if !labReadable(out) {
				if bytes.HasPrefix(out, []byte{0x1f, 0x8b}) {
					if got := walk(out, h, around, deep+1); got != nil {
						return got
					}
				}
				continue
			}
			l := downLayer{strings.Join(h, " + "), cutChars(labHide(string(out), around), downCmdMax)}
			if strings.Contains(string(out), u) {
				return []downLayer{l}
			}
			if got := walk(out, nil, around+"\n"+string(out), deep+1); got != nil {
				return append([]downLayer{l}, got...)
			}
		}
		return nil
	}
	return walk([]byte(cmd), nil, cmd, 0)
}

// downViews lists the addresses, the ones to act on first. Caller holds b.mu.
func (b *brain) downViews(now time.Time) ([]downView, downStats) {
	who := map[string]int{}
	for _, p := range b.S.Profiles {
		for _, u := range p.URLs {
			who[u]++
		}
	}
	st := downStats{Won: b.game().DownXP}
	out := []downView{}
	for u, n := range b.S.URLInfo {
		rep := n.reported()
		if !shareable(u) && rep == "" {
			continue
		}
		v := b.downView(u, n, who[u], now)
		switch v.State {
		case "new", "wait", "known", "unsure":
			st.Waiting++
			if v.State == "new" {
				st.New++
			}
		case "old":
			st.Old++
		case "gone":
			st.Gone++
		case "covered":
			st.Covered++
		case "skip":
			st.Skipped++
		case "up":
			st.Up++
		case "down":
			if v.After {
				st.Down++
			}
		}
		if rep != "" {
			st.Reported++
			if v.State != "down" && !v.Paid {
				st.Play += v.Worth
			}
		}
		out = append(out, v)
	}
	rank := map[string]int{"new": 0, "known": 1, "wait": 2, "unsure": 3, "up": 4, "unknown": 5, "sent": 6, "down": 7}
	place := func(v downView) int {
		if r, ok := rank[v.State]; ok {
			return r
		}
		return 9
	}
	slices.SortFunc(out, func(x, y downView) int {
		if d := place(x) - place(y); d != 0 {
			return d
		}
		if x.Run != y.Run {
			if x.Run {
				return -1
			}
			return 1
		}
		if x.Attackers != y.Attackers {
			return y.Attackers - x.Attackers
		}
		if x.Used != y.Used {
			return strings.Compare(y.Used, x.Used)
		}
		return strings.Compare(x.URL, y.URL)
	})
	return out[:min(len(out), downShown)], st
}

func (b *brain) downView(u string, n *urlNote, attackers int, now time.Time) downView {
	if n.Hidden && !n.peeled {
		n.layers, n.peeled = downLayers(n.Cmd, u), true
	}
	v := downView{URL: u, State: n.state(now), Kind: downKind(u), Attackers: max(attackers, len(n.IPs), 1), Traps: append([]string{}, n.Traps...),
		Run: n.Run, Hidden: n.Hidden, Cmd: n.Cmd, Layers: append([]downLayer{}, n.layers...), First: n.First, Used: n.Used,
		Checked: n.Checked, Listed: n.Listed, Malware: n.Malware, Larted: n.Larted, Sent: n.Sent, Told: n.Told, Reported: n.reported(), Nudge: n.Nudge, Host: n.Host}
	if v.First == "" {
		v.First = n.Seen
	}
	if n.Tried > n.Checked {
		v.Tried = n.Tried
	}
	v.Locked = len(v.Layers) > 0 && n.Opened == "" && v.Reported == ""
	v.Bounty = append([]downPart{}, n.bounty(v.Attackers, now)...)
	v.Worth, v.Paid, v.Decided = bountySum(v.Bounty), n.Paid != "", n.Points
	v.Fresh = v.Paid && n.Prize != nil && n.Watch == ""
	v.CanSend = n.canSend(u, now)
	v.Shots, v.Reason = b.downShots(u, n, now), b.shotReason(u, n)
	if v.State == "down" {
		v.Off, v.After = n.offAt()
	}
	return v
}

// canSend: a public download nobody listed, not sent, and used lately.
func (n *urlNote) canSend(u string, now time.Time) bool {
	return shareable(u) && n.Listed == "" && n.Sent == "" && n.fresh(now)
}

// downOne is the answer to every click: the address as it is now.
func (b *brain) downOne(u string) (any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.S.URLInfo[u]
	if n == nil {
		return nil, errLabGone
	}
	v := b.downView(u, n, b.downAttackers(u, n), time.Now())
	v.Told = map[string]string{} // a copy: it is written out after the lock
	for k, t := range n.Told {
		v.Told[k] = t
	}
	return map[string]any{"url": v}, nil
}

// ---------- asking and sending ----------

var errNoKey = errors.New("set the URLhaus Auth-Key in the settings first")

// downAsk asks URLhaus about one address and books the answer. The question goes
// to abuse.ch, never to the host of the address. Called without b.mu.
func (b *brain) downAsk(ctx context.Context, u string) (urlAnswer, error) {
	b.mu.Lock()
	key := b.cfg.URLhausKey
	b.mu.Unlock()
	if key == "" {
		return urlAnswer{}, errNoKey
	}
	a, err := lookURLhaus(ctx, u, key)
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if b.S.URLInfo == nil {
		b.S.URLInfo = map[string]*urlNote{}
	}
	n := b.S.URLInfo[u]
	if n == nil {
		n = &urlNote{Seen: now}
		b.S.URLInfo[u] = n
	}
	if err != nil {
		n.Tried = now
		return a, err
	}
	before := n.state(time.Now())
	if n.Listed == "online" { // known before Up was kept
		n.Up = max(n.Up, n.Checked)
	}
	n.Checked, n.Tried, n.Listed, n.Malware, n.Added, n.LastOn, n.Larted, n.Took = now, "", a.Listed, a.Malware, a.Added, a.LastOn, a.Larted, a.Took
	if a.Listed == "online" {
		n.Up = now
	}
	b.bountyPay(u, n)
	if after := n.state(time.Now()); after != before {
		b.downScore()
		fanout(b.clients, "lab", map[string]any{"url": u})
	}
	return a, nil
}

// sendURLs submits addresses to URLhaus, asking first about each: what somebody
// else listed in the meantime is not sent again, and without an answer nothing
// goes out. Called without b.mu.
func (b *brain) sendURLs(ctx context.Context, urls []string) (sent []string, said string, err error) {
	b.mu.Lock()
	now := time.Now()
	key, today, count := b.cfg.URLhausKey, now.UTC().Format("2006-01-02"), 0
	for _, n := range b.S.URLInfo {
		if strings.HasPrefix(n.Sent, today) {
			count++
		}
	}
	daily := b.cfg.URLhausDaily
	if daily <= 0 {
		daily = 100
	}
	var todo []string
	for _, u := range urls {
		if n := b.S.URLInfo[u]; n != nil && n.canSend(u, now) && !b.urlhausBusy[u] && !slices.Contains(todo, u) {
			todo = append(todo, u)
		}
	}
	switch {
	case key == "":
		err = errNoKey
	case len(todo) == 0:
		err = errors.New("pick at least one URL that was used in the last 48 hours and not sent yet")
	case count+len(b.urlhausBusy)+len(todo) > daily:
		err = fmt.Errorf("the daily limit of %d is reached", daily)
	}
	if err != nil {
		b.mu.Unlock()
		return nil, "", err
	}
	if b.urlhausBusy == nil {
		b.urlhausBusy = map[string]bool{}
	}
	for _, u := range todo {
		b.urlhausBusy[u] = true
	}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		for _, u := range todo {
			delete(b.urlhausBusy, u)
		}
		b.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	failed := 0
	var last error
	for _, u := range todo {
		switch a, e := b.downAsk(ctx, u); {
		case e != nil:
			failed, last = failed+1, e
		case a.Listed == "":
			sent = append(sent, u)
		}
	}
	if len(sent) == 0 {
		if failed > 0 {
			return nil, "", fmt.Errorf("nothing was sent, the check came first and failed: %w", last)
		}
		return nil, "", nil // all listed by now
	}
	if said, err = postURLhaus(sent, key); err != nil {
		return nil, "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	at := time.Now().UTC().Format(time.RFC3339)
	for _, u := range sent {
		if n := b.S.URLInfo[u]; n != nil {
			before := n.state(time.Now())
			n.Sent = at
			b.bountyLock(u, n)
			b.decided(n, before)
		}
	}
	b.downScore()
	if failed > 0 {
		err = fmt.Errorf("%d not sent, URLhaus did not answer about them: %w", failed, last)
	}
	return sent, said, err
}

// downSend reports one address from the lab.
func (b *brain) downSend(ctx context.Context, u string) error {
	b.mu.Lock()
	if b.S.URLInfo[u] == nil {
		b.mu.Unlock()
		return errLabGone
	}
	ip := b.downWho(u)
	b.mu.Unlock()
	sent, _, err := b.sendURLs(ctx, []string{u})
	if len(sent) > 0 && ip != "" {
		b.mu.Lock()
		b.eventK(3, ip, "sent 1 download URL(s) to URLhaus", "report")
		b.mu.Unlock()
	}
	return err
}

// ---------- the operator's marks ----------

// downMark records what the operator says of an address: told its host or its
// owner, not malware, or opened from under its encoding. Caller holds b.mu.
func (b *brain) downMark(u, what string, on bool) error {
	n := b.S.URLInfo[u]
	if n == nil {
		return errLabGone
	}
	before, at := n.state(time.Now()), ""
	if on {
		at = time.Now().UTC().Format(time.RFC3339)
	}
	switch what {
	case "host", "owner":
		if n.Told == nil {
			n.Told = map[string]string{}
		}
		n.Nudge = at
		if !on {
			delete(n.Told, what)
		} else if n.Told[what] == "" { // a reminder does not move the first date
			n.Told[what] = at
		}
	case "skip":
		n.Skip = at
	case "open":
		n.Opened = at
	case "seen": // watched it go dark
		n.Watch = at
	default:
		return errLabInput
	}
	b.bountyLock(u, n)
	if on && (what == "host" || what == "owner" || what == "skip") {
		b.decided(n, before)
	}
	b.downScore()
	return nil
}

// downScore updates what the achievements count.
func (b *brain) downScore() {
	g := b.game()
	reports, dark, hosts, opened := 0, 0, 0, 0
	for _, n := range b.S.URLInfo {
		if n.reported() != "" {
			reports++
			if _, worked := n.offAt(); worked && n.Listed == "offline" {
				dark++
			}
		}
		if n.Told["host"] != "" {
			hosts++
		}
		if n.Opened != "" {
			opened++
		}
	}
	g.DownReports, g.DownDark = max(g.DownReports, reports), max(g.DownDark, dark)
	g.DownHosts, g.DownOpened = max(g.DownHosts, hosts), max(g.DownOpened, opened)
	b.checkAchievements()
	b.gameDirty = true
}

// ---------- who hosts the file ----------

var downResolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// downHost finds the abuse mailbox of whoever hosts the file. For a name this
// asks the DNS, and the question can reach a name server the attacker watches:
// only ever on the operator's click. Called without b.mu.
func (b *brain) downHost(ctx context.Context, u string) error {
	b.mu.Lock()
	n := b.S.URLInfo[u]
	b.mu.Unlock()
	pu, err := url.Parse(u)
	if n == nil || err != nil {
		return errLabGone
	}
	ip := pu.Hostname()
	if net.ParseIP(ip) == nil {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		all, err := downResolve(ctx, ip)
		ip = ""
		for _, a := range all {
			if x, ok := publicAddr(a.Unmap().String()); ok {
				ip = x.String()
				break
			}
		}
		if err != nil || ip == "" {
			return errors.New("this name leads nowhere right now")
		}
	}
	ni := b.lookupNet(ip)
	if ni == nil {
		return errors.New("the registries did not say who hosts it")
	}
	b.mu.Lock()
	n.Host = &urlHost{IP: ip, Name: ni.Name, Abuse: ni.Abuse, At: time.Now().UTC().Format(time.RFC3339)}
	b.mu.Unlock()
	return nil
}

// ---------- the automatic check ----------

func (b *brain) downAuto(on bool) {
	b.mu.Lock()
	b.S.URLAuto.On = on
	b.mu.Unlock()
}

// downTick asks at most one question: about an address never checked, then about
// a report to follow. It never sends a report. Called without b.mu.
func (b *brain) downTick(ctx context.Context, now time.Time) {
	b.mu.Lock()
	a := &b.S.URLAuto
	if day := now.UTC().Format("2006-01-02"); a.Day != day {
		a.Day, a.Used = day, 0
	}
	pick, best := "", ""
	if a.On && b.cfg.URLhausKey != "" && a.Used < downPerDay {
		since := func(d time.Duration) string { return now.Add(-d).UTC().Format(time.RFC3339) }
		for u, n := range b.S.URLInfo {
			key := ""
			switch st := n.state(now); {
			case !shareable(u) || n.Tried > since(downRetry):
			case st == "wait":
				key = "0" + n.Used
			case (st == "sent" || st == "up" || st == "unknown") && max(n.Checked, n.Sent) <= since(downAgain):
				key = "1" + n.Checked
			}
			if key != "" && (pick == "" || key < best || key == best && u < pick) {
				pick, best = u, key
			}
		}
	}
	if pick != "" {
		a.Used++
	}
	b.mu.Unlock()
	if pick != "" {
		b.downAsk(ctx, pick)
		b.downFollow(ctx, pick)
	}
}

func (b *brain) downAutoView() map[string]any {
	used := b.S.URLAuto.Used
	if b.S.URLAuto.Day != time.Now().UTC().Format("2006-01-02") {
		used = 0
	}
	return map[string]any{"on": b.S.URLAuto.On, "used": used, "max": downPerDay, "key": b.cfg.URLhausKey != ""}
}
