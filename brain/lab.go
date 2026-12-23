package main

// The lab: what attackers typed that this server had never seen, explained
// (labbrief.go), put together when it comes from the same hands (labcase.go), and
// recognised when it comes back.
//
// Every visit (one address on one trap, until it goes quiet) is compared with
// the shapes already seen on that trap. "New" always means new to this server.
// Nothing here bans, reports, connects anywhere or runs anything, and nothing
// reaches the public page. Call everything with b.mu held.

import (
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	labQuiet     = 30 * time.Minute // a visit is over after this much silence
	labNear      = 0.6              // from here up, two commands are the same thing
	labTextMax   = 16 << 10         // text kept of one visit
	labStepsMax  = 40
	labShapesMax = 60 // shapes compared per visit
	labPerIP     = 3  // finds a day from one address
	labPerDay    = 20 // finds a day in all
	labWaiting   = 200
	labKnownTrap = 1000
	labKnownMax  = 5000
	labOpenMax   = 2000 // visits followed at once
)

// labFind is one visit with something never seen before.
type labFind struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind"` // "new", or "variant" of a named strain
	Trap   string   `json:"trap"`
	IP     string   `json:"ip"`
	T      string   `json:"t"`
	Title  string   `json:"title"` // the first step of the first new command that does something
	Why    string   `json:"why"`
	Near   string   `json:"near,omitempty"` // the strain a variant is close to
	Steps  []string `json:"steps"`          // passwords masked
	Others int      `json:"others"`         // commands left out: they only look around
	Cut    bool     `json:"cut,omitempty"`  // part of the text was dropped
	Shapes []string `json:"shapes"`

	Seen int      `json:"seen,omitempty"` // times it came back
	Last string   `json:"last,omitempty"`
	IPs  []string `json:"ips,omitempty"` // who came back with it, besides IP

	Decoded []labDecoded `json:"decoded,omitempty"`

	said   *labBrief // see brief
	enc    []int     // steps that look encoded, worked out once
	diff   []labLine // with the strain it is close to, as it was
	diffOf string    // strain and form the diff was made with
}

// labStrain is a tool or script the operator named.
type labStrain struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Note     string         `json:"note"`
	Source   string         `json:"source"`
	First    string         `json:"first"`
	Last     string         `json:"last"`
	Seq      []string       `json:"seq"`    // techniques in order: the fingerprint
	Steps    []string       `json:"steps"`  // the latest specimen, what a variant is compared with
	Shapes   [][]string     `json:"shapes"` // one set per specimen studied
	Traps    map[string]int `json:"traps"`
	IPs      []string       `json:"ips"`     // the latest ones
	IPCount  int            `json:"ipCount"` // all of them
	Seen     int            `json:"seen"`    // times it came back
	Variants int            `json:"variants"`
	Decoded  []labDecoded   `json:"decoded,omitempty"` // of Steps
	Hosts    []labHost      `json:"hosts,omitempty"`   // servers used by the specimens studied
	Marks    []string       `json:"marks,omitempty"`   // what else would give it away

	said *labBrief
	told string // the day its return was last announced
	enc  []int
}

// labDay counts the finds of one day, for the limits.
type labDay struct {
	Total int            `json:"total"`
	ByIP  map[string]int `json:"byIp"`
}

type labState struct {
	Finds   []*labFind          `json:"finds"`
	Strains []*labStrain        `json:"strains"`
	Known   map[string][]string `json:"known"`   // trap -> shapes seen there, oldest first
	Dropped map[string]int      `json:"dropped"` // day -> finds over the limits
	Days    map[string]*labDay  `json:"days"`
	Links   []labLink           `json:"links,omitempty"`
	Counted bool                `json:"counted,omitempty"` // who came back was counted from the logs
}

func (l *labState) init() {
	if l.Known == nil {
		l.Known = map[string][]string{}
	}
	if l.Dropped == nil {
		l.Dropped = map[string]int{}
	}
	if l.Days == nil {
		l.Days = map[string]*labDay{}
	}
}

// labVisit is a visit still going on. Kept in memory only.
type labVisit struct {
	trap, ip    string
	first, last time.Time
	cmds        []string // the ones that do something, whole
	size        int
	others      int
	cut         bool
	shapes      []string
	has         map[string]bool
}

// ---------- what comes in ----------

// labSee takes one command, whole, as the trap logged it.
func (b *brain) labSee(at time.Time, trap, ip, text string) {
	if ip == "" || strings.TrimSpace(text) == "" || b.allowed(ip) {
		return
	}
	key := trap + "|" + ip
	v := b.labOpen[key]
	if v != nil && at.Sub(v.last) >= labQuiet {
		b.labClose(key)
		v = nil
	}
	if v == nil {
		if len(b.labOpen) >= labOpenMax {
			old := ""
			for k, o := range b.labOpen {
				if old == "" || o.last.Before(b.labOpen[old].last) {
					old = k
				}
			}
			b.labClose(old)
		}
		v = &labVisit{trap: trap, ip: ip, first: at, has: map[string]bool{}}
		if b.labOpen == nil {
			b.labOpen = map[string]*labVisit{}
		}
		b.labOpen[key] = v
	}
	v.last = at
	if len(v.shapes) >= labShapesMax || v.size >= labTextMax {
		v.cut = true
		return
	}
	if room := labTextMax - v.size; len(text) > room {
		for room > 0 && !utf8.RuneStart(text[room]) {
			room--
		}
		text, v.cut = text[:room], true
	}
	shape := labNorm(text)
	if !labActs(trap, shape) {
		v.others++
		return
	}
	if v.has[shape] {
		return
	}
	v.has[shape] = true
	v.shapes = append(v.shapes, shape)
	v.cmds = append(v.cmds, text)
	v.size += len(text)
}

// labLure is what the lab reads of a decoy's log line, "" for nothing.
func labLure(trap, action, detail string) string {
	switch trap {
	case "maze", "burner": // they only count
		return ""
	case "docker":
		if action == "create" { // "image | command | flags": the command may hold pipes of its own
			i, j := strings.Index(detail, " | "), strings.LastIndex(detail, " | ")
			if i < 0 || j <= i {
				return "docker create " + detail
			}
			head := "docker create " + detail[:i]
			if flags := detail[j+3:]; flags != "" {
				head += " (" + flags + ")"
			}
			return head + "\n" + detail[i+3:j]
		}
	}
	return action + " " + detail
}

// labTick closes the visits that went quiet.
func (b *brain) labTick(now time.Time) {
	var over []string
	for k, v := range b.labOpen {
		if now.Sub(v.last) >= labQuiet {
			over = append(over, k)
		}
	}
	slices.SortFunc(over, func(x, y string) int {
		if c := b.labOpen[x].first.Compare(b.labOpen[y].first); c != 0 {
			return c
		}
		return strings.Compare(x, y)
	})
	for _, k := range over {
		b.labClose(k)
	}
}

// ---------- the shapes already seen ----------

// labTok keeps the pieces of a shape, so that closing a visit stays quick.
func (b *brain) labTok(shape string) map[string]bool {
	t := b.labToks[shape]
	if t == nil {
		if b.labToks == nil || len(b.labToks) > 2*labKnownMax {
			b.labToks = map[string]map[string]bool{}
		}
		t = labTokens(shape)
		b.labToks[shape] = t
	}
	return t
}

func (b *brain) labKnows(trap, shape string) bool { return slices.Contains(b.lab.Known[trap], shape) }

func (b *brain) labKnow(trap, shape string) {
	if b.labKnows(trap, shape) {
		return
	}
	b.lab.Known[trap] = append(b.lab.Known[trap], shape)
	b.labDirty = true
	if len(b.lab.Known[trap]) > labKnownTrap {
		b.labForget(trap)
	}
	n, big := 0, trap
	for t, k := range b.lab.Known {
		n += len(k)
		if len(k) > len(b.lab.Known[big]) {
			big = t
		}
	}
	if n > labKnownMax {
		b.labForget(big)
	}
}

// labForget drops the oldest shape of a trap that no strain or waiting find needs.
func (b *brain) labForget(trap string) {
	keep := map[string]bool{}
	for _, f := range b.lab.Finds {
		for _, s := range f.Shapes {
			keep[s] = true
		}
	}
	for _, st := range b.lab.Strains {
		for _, set := range st.Shapes {
			for _, s := range set {
				keep[s] = true
			}
		}
	}
	k := b.lab.Known[trap]
	i := slices.IndexFunc(k, func(s string) bool { return !keep[s] })
	if i < 0 {
		i = 0
	}
	b.lab.Known[trap] = slices.Delete(k, i, i+1)
}

// labNearest is the shape already seen on a trap that is closest to this one.
func (b *brain) labNearest(trap, shape string) (top float64, like string) {
	key := trap + "|" + shape
	if m, ok := b.labMemo[key]; ok {
		return m.top, m.like
	}
	tok := b.labTok(shape)
	for _, k := range b.lab.Known[trap] {
		if x := labSim(tok, b.labTok(k)); x > top {
			top, like = x, k
		}
	}
	if b.labMemo != nil {
		b.labMemo[key] = labClosest{top, like}
	}
	return top, like
}

type labClosest struct {
	top  float64
	like string
}

// labFindOf is the waiting find a visit repeats.
func (b *brain) labFindOf(has map[string]bool) *labFind {
	var best *labFind
	top := 0.0
	for _, f := range b.lab.Finds {
		if share := labShare(f.Shapes, has); share > top {
			best, top = f, share
		}
	}
	return best
}

func (f *labFind) meet(ip string, at time.Time) {
	f.Seen++
	f.Last = max(f.Last, at.UTC().Format(time.RFC3339))
	if ip != f.IP && !slices.Contains(f.IPs, ip) && len(f.IPs) < labIPsMax {
		f.IPs = append(f.IPs, ip)
	}
}

// ---------- the end of a visit ----------

func (b *brain) labClose(key string) {
	v := b.labOpen[key]
	delete(b.labOpen, key)
	if v == nil || len(v.shapes) == 0 {
		return
	}
	at := v.first.UTC().Format(time.RFC3339)
	st := b.labStrainOf(v.has)
	if st != nil && !b.labRecount {
		b.labSighting(st, v.trap, v.ip, v.last)
	}
	var fresh []string
	seen := maps.Clone(v.has) // with the known shapes these are close to
	best, near := 0.0, st
	for _, s := range v.shapes {
		if b.labKnows(v.trap, s) {
			continue
		}
		top, like := b.labNearest(v.trap, s)
		if top >= labNear {
			seen[like] = true
		}
		if like := b.labLike(s); like != nil {
			if near == nil {
				near = like
			}
		} else if top >= labNear {
			continue // close to something seen and never named: nothing to learn
		}
		best = max(best, top)
		fresh = append(fresh, s)
	}
	if b.labRecount || len(fresh) == 0 {
		if f := b.labFindOf(seen); f != nil && st == nil && (f.IP != v.ip || f.T != at) {
			f.meet(v.ip, v.last)
			b.labDirty = true
		}
		if b.labRecount {
			return
		}
		for _, s := range v.shapes {
			b.labKnow(v.trap, s)
		}
		return
	}
	if !b.labRoom(v.ip, at[:10]) {
		b.lab.Dropped[at[:10]]++ // not remembered: it can still be found on another address
		b.labDirty = true
		return
	}
	f := &labFind{Kind: "new", Trap: v.trap, IP: v.ip, T: at, Others: v.others, Cut: v.cut, Shapes: v.shapes}
	h := fnv.New64a()
	fmt.Fprintf(h, "%s|%s|%s|%s", at, v.trap, v.ip, v.shapes[0])
	f.ID = fmt.Sprintf("%016x", h.Sum64())
	for i, c := range v.cmds {
		steps := labMask(labSteps(c))
		if f.Title == "" && slices.Contains(fresh, v.shapes[i]) && len(steps) > 0 {
			n := max(0, slices.IndexFunc(steps, func(s string) bool { return labActs(v.trap, labNorm(s)) }))
			f.Title = cut(steps[n], 80)
		}
		f.Steps = append(f.Steps, steps...)
	}
	if n := labStepsMax - 1; len(f.Steps) > labStepsMax {
		f.Steps = append(f.Steps[:n:n], strings.Join(f.Steps[n:], "\n"))
	}
	pieces := "1 piece"
	if len(fresh) > 1 {
		pieces = fmt.Sprintf("%d pieces", len(fresh))
	}
	switch {
	case near != nil:
		f.Kind, f.Near = "variant", near.ID
		n := 0
		for _, l := range b.labCompare(f, near) {
			if l.Op != "same" {
				n++
			}
		}
		f.Why = fmt.Sprintf("Close to %s, %s changed.", near.Name, plural(n, "line", "lines"))
	case len(b.lab.Known[v.trap]) == 0:
		f.Why = "Nothing like it on this trap yet."
	default:
		f.Why = fmt.Sprintf("%s never seen here. Closest match: %d%%.", pieces, int(best*100))
	}
	b.lab.Finds = append(b.lab.Finds, f)
	for _, s := range v.shapes {
		b.labKnow(v.trap, s)
	}
	b.labChanged()
}

// labRoom counts a find against the limits of its day, or says there is no room:
// one busy address must not bury what the others bring.
func (b *brain) labRoom(ip, day string) bool {
	d := b.lab.Days[day]
	if d == nil {
		d = &labDay{ByIP: map[string]int{}}
		b.lab.Days[day] = d
		for len(b.lab.Days) > 2 {
			delete(b.lab.Days, labOldest(b.lab.Days))
		}
		for len(b.lab.Dropped) > 14 {
			delete(b.lab.Dropped, labOldest(b.lab.Dropped))
		}
	}
	if len(b.lab.Finds) >= labWaiting || d.Total >= labPerDay || d.ByIP[ip] >= labPerIP {
		return false
	}
	d.Total++
	d.ByIP[ip]++
	return true
}

func labOldest[V any](m map[string]V) string {
	old := ""
	for k := range m {
		if old == "" || k < old {
			old = k
		}
	}
	return old
}

// labMask hides the passwords a script plants.
func labMask(steps []string) []string {
	out := maskSetPWLines(steps)
	for i, s := range out {
		out[i] = reLabEchoPW.ReplaceAllString(s, `${1}<PASSWORD>${2}`)
	}
	return out
}

// labLine is one line of a comparison.
type labLine struct {
	Op   string `json:"op"` // "same", "add" or "del"
	Text string `json:"text"`
}

// labDiff compares two scripts step by step, by shape.
func labDiff(old, now []string) []labLine {
	a, c := make([]string, len(old)), make([]string, len(now))
	for i, s := range old {
		a[i] = labNorm(s)
	}
	for i, s := range now {
		c[i] = labNorm(s)
	}
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(c)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(c) - 1; j >= 0; j-- {
			if a[i] == c[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	out := []labLine{}
	i, j := 0, 0
	for i < len(a) || j < len(c) {
		switch {
		case i < len(a) && j < len(c) && a[i] == c[j]:
			out = append(out, labLine{"same", now[j]})
			i, j = i+1, j+1
		case j == len(c) || (i < len(a) && lcs[i+1][j] >= lcs[i][j+1]):
			out = append(out, labLine{"del", old[i]})
			i++
		default:
			out = append(out, labLine{"add", now[j]})
			j++
		}
	}
	return out
}

// labCompare is the diff of a variant with its strain, made again only when the
// strain got a new form: with many long finds waiting it is slow.
func (b *brain) labCompare(f *labFind, st *labStrain) []labLine {
	if of := fmt.Sprintf("%s/%d", st.ID, st.Variants); f.diffOf != of {
		f.diff, f.diffOf = labDiff(st.Steps, f.Steps), of
	}
	return f.diff
}

// labChanged marks the lab for saving and tells the open dashboards. Never the
// public page: names and finds are the operator's.
func (b *brain) labChanged() {
	b.labDirty = true
	fanout(b.clients, "lab", map[string]any{"waiting": len(b.lab.Finds)})
}
