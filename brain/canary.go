package main

// Stolen canary keys. The bait files hold an AWS key made on canarytokens.org: it opens
// nothing, and whoever tries it, from anywhere, sets off an alert. Canarytokens sends that
// alert here, to an address only it knows; the operator can also type in the ones that
// came by email. The brain keeps who read the files with the key in them and puts the two
// ends together: who took it, who used it. It only listens: nothing is sent, nobody is
// banned, and none of it shows on the public page.

import (
	"cmp"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	canaryHook     = "/hook/canary/"
	canaryBodyMax  = 64 << 10
	canaryMaxReads = 600
	canaryMaxUses  = 300
	canaryKeep     = 180 * 24 * time.Hour
	canaryBack     = 90 * 24 * time.Hour // how long before its use a key may have been taken
	canarySame     = 10 * time.Minute    // the same try again
	canaryXP       = 100
)

type canaryRead struct {
	IP   string `json:"ip"`
	At   int64  `json:"at"`
	File string `json:"file"`
	Via  string `json:"via"` // web, shell
}

type canaryUse struct {
	ID     string `json:"id"`
	At     int64  `json:"at"`
	Last   int64  `json:"last"`
	N      int    `json:"n"`
	Kind   string `json:"kind"` // used, exposed: found published somewhere
	IP     string `json:"ip,omitempty"`
	Agent  string `json:"agent,omitempty"`
	Action string `json:"action,omitempty"`
	Where  string `json:"where,omitempty"` // of an exposed key
	Manual bool   `json:"manual,omitempty"`
}

type canaryState struct {
	Secret string       `json:"secret"`
	Made   int64        `json:"made"`  // when the address was made
	Heard  int64        `json:"heard"` // when Canarytokens last tried the address
	Since  int64        `json:"since"` // the readers are known from here on
	Reads  []canaryRead `json:"reads"`
	Uses   []*canaryUse `json:"uses"`
}

var (
	// the web files with the AWS key in them (lures, baitBody)
	canaryFiles = map[string]bool{"/.env": true, "/wp-config.php.bak": true, "/.aws/credentials": true}
	reAWSShown  = regexp.MustCompile(`(?i)aws_secret_access_key\s*=\s*[A-Za-z0-9/+]{30,}`)
	reAWSFile   = regexp.MustCompile(`[~\w./-]*(?:\.aws/\w+|\.env\b[\w.]*)`)

	errCanaryWhen = errors.New("write the time as in the email, for example 2026-12-24 20:31")
	errCanaryIP   = errors.New("that is not a public address")
	errCanaryGone = errors.New("that alert is no longer in the list")
	errCanaryFull = errors.New("the list is full")
	errCanaryTwin = errors.New("that alert is in the list already")
)

func (b *brain) canaryFile() string { return filepath.Join(b.cfg.DataDir, "canary.json") }

func (b *brain) canaryLoad() {
	raw, err := os.ReadFile(b.canaryFile())
	if err == nil {
		err = json.Unmarshal(raw, &b.canary)
	}
	if err != nil && !os.IsNotExist(err) {
		log.Printf("canary: canary.json is broken (%v), starting again", err)
		b.canary = canaryState{}
	}
	c := &b.canary
	c.Uses = slices.DeleteFunc(c.Uses, func(u *canaryUse) bool { return u == nil })
	if len(c.Secret) < 32 {
		b.canaryRenew(time.Now())
	}
}

func (b *brain) canaryRenew(now time.Time) {
	key := make([]byte, 24)
	if _, err := crand.Read(key); err != nil {
		panic(err)
	}
	b.canary.Secret, b.canary.Made, b.canary.Heard, b.canaryDirty = hex.EncodeToString(key), now.Unix(), 0, true
}

func (b *brain) canarySave() {
	if !b.canaryDirty {
		return
	}
	b.canaryDirty = false
	c, old := &b.canary, time.Now().Add(-canaryKeep).Unix()
	c.Reads = slices.DeleteFunc(c.Reads, func(r canaryRead) bool { return r.At < old })
	c.Reads = c.Reads[max(len(c.Reads)-canaryMaxReads, 0):]
	writeJSON(b.canaryFile(), c)
}

// ---------- who took the key ----------

func (b *brain) canaryTook(at time.Time, ip, file, via string) {
	if ip = clean(ip); ip == "" || b.allowed(ip) || b.isSelf(ip) {
		return
	}
	c := &b.canary
	r := canaryRead{ip, at.Unix(), cut(file, 80), via}
	for i := len(c.Reads) - 1; i >= 0 && i > len(c.Reads)-50; i-- { // the same file again in the same visit
		if x := c.Reads[i]; x.IP == ip && x.File == r.File && r.At-x.At < 3600 {
			return
		}
	}
	c.Reads = append(c.Reads, r)
	b.canaryDirty = true
}

func (b *brain) canaryWeb(at time.Time, ip, detail string) {
	if p, _, _ := strings.Cut(detail, " on "); canaryFiles[p] {
		b.canaryTook(at, ip, p, "web")
	}
}

func (b *brain) canaryShell(at time.Time, ip, cmd, out string) {
	if !reAWSShown.MatchString(out) {
		return
	}
	file := reAWSFile.FindString(cmd)
	if file == "" {
		file = coverShow(cmd, 60)
	}
	b.canaryTook(at, ip, file, "shell")
}

// canaryBackfill reads the logs once, when there is no canary.json yet.
func (b *brain) canaryBackfill(shell, lures string) {
	if fileExists(b.canaryFile()) {
		return
	}
	type seen struct {
		at  time.Time
		add func()
	}
	var all []seen
	first := time.Now()
	read := func(path string, line func(l []byte) (time.Time, func())) {
		room := int64(labReadMax)
		files, _ := filepath.Glob(path + "*")
		slices.SortFunc(files, func(x, y string) int { return cmp.Or(cmp.Compare(len(x), len(y)), cmp.Compare(x, y)) }) // newest first
		for _, f := range files {
			room = labReadLog(f, room, func(l []byte) {
				at, add := line(l)
				if !at.IsZero() && at.Before(first) {
					first = at
				}
				if add != nil {
					all = append(all, seen{at, add})
				}
			})
		}
	}
	if lures != "" {
		read(lures, func(l []byte) (time.Time, func()) {
			var e struct{ T, Trap, IP, Action, Detail string }
			if json.Unmarshal(l, &e) != nil {
				return time.Time{}, nil
			}
			at, err := time.Parse(time.RFC3339, e.T)
			if err != nil || e.Trap != "bait" || e.Action != "file" {
				return at, nil
			}
			return at, func() {
				if !b.brkWasTest(e.IP, at) {
					b.canaryWeb(at, e.IP, e.Detail)
				}
			}
		})
	}
	if shell != "" {
		read(shell, func(l []byte) (time.Time, func()) {
			if !reAWSShown.Match(l) {
				return time.Time{}, nil
			}
			var j struct {
				Event struct{ DateTime, SourceIp, Command, CommandOutput string }
			}
			if json.Unmarshal(l, &j) != nil {
				return time.Time{}, nil
			}
			at, err := time.Parse(time.RFC3339, j.Event.DateTime)
			if err != nil {
				return time.Time{}, nil
			}
			return at, func() {
				if !b.brkWasTest(j.Event.SourceIp, at) {
					b.canaryShell(at, j.Event.SourceIp, j.Event.Command, j.Event.CommandOutput)
				}
			}
		})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range all {
		x.add()
	}
	b.canary.Since, b.canaryDirty = first.Unix(), true
	_ = os.MkdirAll(b.cfg.DataDir, 0o750)
	b.canarySave()
	log.Printf("canary: %d reads of the bait key in the logs", len(b.canary.Reads))
}

// ---------- who used it ----------

// plain keeps what can be printed, on one line.
func plain(s string, n int) string {
	return cut(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) || r == ' ' {
			return r
		}
		return ' '
	}, s), n)
}

// canaryParse reads an alert of Canarytokens. test is the one it sends to try the address.
// manage_url is left out on purpose: whoever has it runs the token.
func canaryParse(raw []byte, now time.Time) (u *canaryUse, test, ok bool) {
	var j struct {
		TokenType  string `json:"token_type"`
		Token      string `json:"token"`
		SrcIP      string `json:"src_ip"`
		Time       string `json:"time"`
		Exposed    string `json:"exposed_time"`
		Location   string `json:"public_location"`
		Memo       string `json:"memo"`
		Additional struct {
			UserAgent string                     `json:"useragent"`
			Agent     string                     `json:"user_agent"`
			SrcIP     string                     `json:"src_ip"`
			Log       map[string]json.RawMessage `json:"aws_key_log_data"`
		} `json:"additional_data"`
	}
	if json.Unmarshal(raw, &j) != nil {
		return nil, false, false
	}
	if j.Token == "a+test+token" || strings.HasPrefix(j.Memo, "Congrats! The newly saved webhook works") {
		return nil, true, true
	}
	if j.Token == "" && j.TokenType == "" {
		return nil, false, false
	}
	u = &canaryUse{Kind: "used", N: 1, IP: clean(j.SrcIP), Agent: plain(cmp.Or(j.Additional.Agent, j.Additional.UserAgent), 160)}
	when := j.Time
	if j.Location != "" || j.Exposed != "" {
		u.Kind, u.Where, u.IP, when = "exposed", plain(j.Location, 200), "", j.Exposed
	}
	names := make([]string, 0, len(j.Additional.Log))
	for k := range j.Additional.Log {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, want := range []string{"eventname", "serviceused"} {
		for _, k := range names {
			if u.Action != "" || strings.ToLower(strings.NewReplacer("_", "", " ", "", "-", "").Replace(k)) != want {
				continue
			}
			var many []string
			var one string
			if json.Unmarshal(j.Additional.Log[k], &many) == nil && len(many) > 0 {
				one = many[0]
			} else {
				_ = json.Unmarshal(j.Additional.Log[k], &one)
			}
			u.Action = plain(one, 80)
		}
	}
	at, err := canaryTime(when)
	if err != nil || at.After(now.Add(time.Hour)) || at.Before(now.AddDate(0, 0, -30)) {
		at = now
	}
	u.At, u.Last = at.Unix(), at.Unix()
	return u, false, true
}

// canaryTime reads a time in UTC, the way the alerts write it.
func canaryTime(s string) (time.Time, error) {
	s = strings.TrimSpace(strings.NewReplacer("(UTC)", "", "UTC", "", "T", " ", "Z", "").Replace(s))
	for _, f := range []string{"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05", "2006-01-02 15:04"} {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errCanaryWhen
}

// canaryAdd files an alert; fresh is false when it is the last one again. Under b.mu.
func (b *brain) canaryAdd(u *canaryUse) (fresh bool) {
	c := &b.canary
	b.canaryDirty = true
	for _, x := range c.Uses {
		if x.Kind == u.Kind && x.IP == u.IP && x.Action == u.Action && x.Where == u.Where && u.At-x.At < int64(canarySame/time.Second) && u.At >= x.At {
			x.N++
			x.Last = max(x.Last, u.At)
			return false
		}
	}
	h := sha256.Sum256([]byte(u.IP + "|" + u.Action + "|" + u.Where + "|" + time.Unix(u.At, 0).String()))
	u.ID = hex.EncodeToString(h[:6])
	c.Uses = append(c.Uses, u)
	slices.SortStableFunc(c.Uses, func(a, z *canaryUse) int { return cmp.Compare(a.At, z.At) })
	c.Uses = c.Uses[max(len(c.Uses)-canaryMaxUses, 0):]
	return true
}

type canaryThief struct {
	IP     string `json:"ip"`
	At     int64  `json:"at"`
	File   string `json:"file"`
	Via    string `json:"via"`
	Others int    `json:"others"` // more addresses had the key: it is only the likely one
	Same   bool   `json:"same"`   // it used the key itself
}

// canaryWho finds who took the key that was used: the same address, or the last that had it.
func (b *brain) canaryWho(u *canaryUse) *canaryThief {
	from := u.At - int64(canaryBack/time.Second)
	if !u.Manual { // it came through the address: that key was made after it
		from = max(from, b.canary.Made)
	}
	var t *canaryThief
	ips := map[string]bool{}
	for _, r := range b.canary.Reads { // oldest first
		if r.At < from || r.At > u.At+120 { // two minutes, for a clock a little behind
			continue
		}
		ips[r.IP] = true
		if t != nil && t.Same && r.IP != u.IP {
			continue
		}
		if t == nil || t.IP != r.IP { // the first file of its visit
			t = &canaryThief{IP: r.IP, At: r.At, File: r.File, Via: r.Via, Same: r.IP == u.IP}
		}
	}
	if t != nil && !t.Same {
		t.Others = len(ips) - 1
	}
	return t
}

// canaryAlarm tells the private page, now. Under b.mu.
func (b *brain) canaryAlarm(u *canaryUse) {
	title, text := "Stolen AWS key used", "Someone tried the bait key"
	if u.Kind == "exposed" {
		title, text = "Stolen AWS key published", "The bait key was found in public"
	}
	if u.Action != "" {
		text += " · " + u.Action
	}
	if u.IP != "" {
		defer b.from("", "bait_aws_key")()
		b.eventK(2, u.IP, "used the AWS key stolen from the bait files"+cond(u.Action != "", " · "+u.Action, ""), "canary")
	}
	b.canaryScore(u)
	b.broadcast("toast", map[string]any{"kind": "heist", "title": title, "text": text, "xp": canaryXP}, nil)
	b.broadcast("canary", b.canaryView(), nil)
}

func (b *brain) canaryScore(u *canaryUse) {
	g := b.game()
	g.KeysUsed++
	if u.Kind == "used" && b.canaryWho(u) != nil {
		g.KeysTraced++
	}
	b.addXP("lures", canaryXP)
	b.checkAchievements()
	b.gameDirty = true
}

func cond(yes bool, a, z string) string {
	if yes {
		return a
	}
	return z
}

// canaryHookAPI is the only door without a password: the address itself is the secret. It
// answers a right address with 200 whatever comes, as Canarytokens gives up on errors.
func (b *brain) canaryHookAPI(w http.ResponseWriter, r *http.Request) {
	got := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, canaryHook), "/")
	b.mu.Lock()
	want := b.canary.Secret
	b.mu.Unlock()
	if r.Method != http.MethodPost || len(want) < 32 || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		http.NotFound(w, r)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, canaryBodyMax+1))
	now := time.Now()
	u, test, ok := canaryParse(raw, now)
	b.mu.Lock()
	switch {
	case !ok || len(raw) > canaryBodyMax:
		log.Printf("canary: an alert that cannot be read (%d bytes)", len(raw))
	case test:
		b.canary.Heard, b.canaryDirty = now.Unix(), true
		b.broadcast("canary", b.canaryView(), nil)
	default:
		if b.canaryAdd(u) {
			b.canaryAlarm(u)
		}
	}
	b.canarySave()
	b.mu.Unlock()
	w.Header().Set("cache-control", "no-store")
	_, _ = io.WriteString(w, "ok\n")
}

// ---------- the page ----------

type canaryUseView struct {
	*canaryUse
	CC      string       `json:"cc"`
	Country string       `json:"country"`
	Known   bool         `json:"known"` // it has a card
	Thief   *canaryThief `json:"thief,omitempty"`
}

func (b *brain) canaryView() map[string]any {
	c := &b.canary
	uses := []canaryUseView{}
	for i := len(c.Uses) - 1; i >= 0 && len(uses) < 60; i-- {
		u := c.Uses[i]
		v := canaryUseView{canaryUse: u, Known: b.S.Profiles[u.IP] != nil}
		if g, ok := b.geo[u.IP]; ok && g.CC != "" {
			v.CC, v.Country = g.CC, g.Name
		}
		if u.Kind == "used" {
			v.Thief = b.canaryWho(u)
		}
		uses = append(uses, v)
	}
	reads, ips := []canaryRead{}, map[string]bool{}
	for i := len(c.Reads) - 1; i >= 0; i-- {
		ips[c.Reads[i].IP] = true
		if len(reads) < 12 {
			reads = append(reads, c.Reads[i])
		}
	}
	return map[string]any{"path": strings.TrimPrefix(canaryHook, "/") + c.Secret, "made": c.Made, "heard": c.Heard, "since": c.Since,
		"uses": uses, "used": len(c.Uses), "reads": reads, "takers": len(ips)}
}

// canaryOf is what a card says of an address: what it took and what became of it.
func (b *brain) canaryOf(ip string) map[string]any {
	took := []canaryRead{}
	for _, r := range b.canary.Reads {
		if r.IP == ip {
			took = append(took, r)
		}
	}
	type later struct {
		IP     string `json:"ip,omitempty"`
		At     int64  `json:"at"`
		Action string `json:"action,omitempty"`
		Others int    `json:"others"`
	}
	used, led := []*canaryUse{}, []later{}
	for _, u := range b.canary.Uses {
		if u.IP == ip {
			used = append(used, u)
		}
		if t := b.canaryWho(u); u.Kind == "used" && t != nil && t.IP == ip && !t.Same {
			led = append(led, later{u.IP, u.At, u.Action, t.Others})
		}
	}
	if len(took)+len(used) == 0 {
		return nil
	}
	return map[string]any{"took": took[max(len(took)-6, 0):], "used": used[max(len(used)-6, 0):], "led": led[max(len(led)-6, 0):]}
}

// canaryManual files an alert that came by email.
func (b *brain) canaryManual(when, ip, action, agent string, now time.Time) error {
	at, err := canaryTime(when)
	if err != nil || at.After(now.Add(time.Minute)) || at.Before(now.Add(-canaryKeep)) {
		return errCanaryWhen
	}
	addr, ok := publicAddr(strings.TrimSpace(ip))
	if !ok {
		return errCanaryIP
	}
	if len(b.canary.Uses) >= canaryMaxUses {
		return errCanaryFull
	}
	u := &canaryUse{Kind: "used", N: 1, At: at.Unix(), Last: at.Unix(), IP: addr.String(), Action: plain(action, 80), Agent: plain(agent, 160), Manual: true}
	if !b.canaryAdd(u) {
		return errCanaryTwin
	}
	if _, known := b.geo[u.IP]; !known && b.cfg.Geo == "ip-api" {
		b.geoQueue[u.IP] = true
	}
	b.canaryScore(u)
	return nil
}

func (b *brain) canaryRoutes(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc(canaryHook, b.canaryHookAPI)
	say := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/canary", auth(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		j, _ := json.Marshal(b.canaryView())
		b.mu.Unlock()
		say(w, http.StatusOK, json.RawMessage(j))
	}))
	type body struct{ ID, When, IP, Action, Agent string }
	post := func(do func(q body) error) http.HandlerFunc {
		return auth(func(w http.ResponseWriter, r *http.Request) {
			// a custom header: a page on another site cannot send it without a CORS preflight we never answer
			if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" {
				say(w, http.StatusMethodNotAllowed, map[string]string{"error": "use POST from the dashboard"})
				return
			}
			var q body
			if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&q) != nil {
				say(w, http.StatusBadRequest, map[string]string{"error": "that cannot be read"})
				return
			}
			b.mu.Lock()
			err := do(q)
			b.canarySave()
			j, _ := json.Marshal(b.canaryView())
			b.mu.Unlock()
			if err != nil {
				say(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			say(w, http.StatusOK, json.RawMessage(j))
		})
	}
	mux.HandleFunc("/api/canary/add", post(func(q body) error { return b.canaryManual(q.When, q.IP, q.Action, q.Agent, time.Now()) }))
	mux.HandleFunc("/api/canary/remove", post(func(q body) error {
		n := len(b.canary.Uses)
		b.canary.Uses = slices.DeleteFunc(b.canary.Uses, func(u *canaryUse) bool { return u.ID == q.ID })
		if len(b.canary.Uses) == n {
			return errCanaryGone
		}
		b.canaryDirty = true
		return nil
	}))
	mux.HandleFunc("/api/canary/renew", post(func(q body) error { b.canaryRenew(time.Now()); return nil }))
}
