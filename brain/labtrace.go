package main

// Trace: the operator picks two pieces of the lab, finds or strains, and points
// at the fragment that gives them away. The answer comes from the logs still on
// disk: a fragment only links two pieces when nobody else uses it.
//
// The families (intel.go) link addresses by themselves. This links scripts, by
// hand, and says why a clue does not hold.

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	reLabFrag   = regexp.MustCompile(`<[A-Z]+>|[^\s:"']{0,4}…|[A-Za-z0-9+/=]{40,}|[\w.-]{3,}`)
	reLabWord   = regexp.MustCompile(`[\w.-]{3,}`)
	reLabFigure = regexp.MustCompile(`^[\d.\-_]+$`)
)

// labEveryday are words found in scripts of every kind. Rare here or not, they
// say nothing about who wrote one.
var labEveryday = func() map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(`
		aarch64 armv5l armv6l armv7l i386 i486 i586 i686 mips mipsel powerpc sparc x86_64 amd64 arm64 linux gnueabi
		alpine busybox centos debian postgres redis ubuntu docker container image create privileged mounts payload config module
		dbfilename slaveof stop-writes-on-bgsave-error rdbcompression backup backup1 backup2 backup3 backup4 persistentvolume
		base32 base64 gunzip gzip openssl python python2 python3 perl bash dash curl wget tftp ftpget lwp-download http https
		apt-get install update awk grep egrep cut head tail sort uniq xargs sleep nohup setsid disown timeout killall pkill
		chmod chown chattr chroot nsenter mkdir mktemp touch crontab crontabs cron.d cron.daily cron.hourly spool systemctl systemd service
		authorized_keys known_hosts .ssh ssh-rsa ssh-ed25519 chpasswd passwd shadow useradd usermod sudoers sudo root admin user
		exploit upload heist delete query append flush module agentbait encryptwallet walletlock containers indices checkin
		uname nproc lscpu lspci lsmod uptime whoami hostname ifconfig netstat meminfo cpuinfo version os-release proc self
		histfile histsize histcontrol history unset export source eval exec echo printf while done then else shell command
		bin sbin usr local etc var tmp opt home root dev null shm mnt host lib share data index.html
		application content-type json user-agent mozilla select from where insert delete drop table database
		readme read_me ransom bitcoin wallet address password localhost iptables firewalld ufw selinux setenforce rc.local
		scripts script start stop restart status enable model name true false none`) {
		out[w] = true
	}
	return out
}()

// labPart is a stretch of a line: a fragment to click, or what stands between two.
type labPart struct {
	T    string `json:"t"`
	Frag bool   `json:"frag,omitempty"`
}

// labSplit cuts a line into fragments. Masked passwords and placeholders are
// not fragments; a long key or encoded text is a single one.
func labSplit(line string) []labPart {
	var out []labPart
	at := 0
	add := func(from, to int, frag bool) {
		if from > at {
			out = append(out, labPart{T: line[at:from]})
		}
		if frag {
			out = append(out, labPart{line[from:to], true})
		} else if to > from {
			out = append(out, labPart{T: line[from:to]})
		}
		at = to
	}
	for _, m := range reLabFrag.FindAllStringIndex(line, -1) {
		s := line[m[0]:m[1]]
		switch {
		case s[0] == '<' || strings.HasSuffix(s, "…"):
			add(m[0], m[1], false)
		case len(s) >= 40 && strings.ContainsAny(s, "+/=") && !(strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(s, "0123456789")):
			for _, w := range reLabWord.FindAllStringIndex(s, -1) { // a long path
				add(m[0]+w[0], m[0]+w[1], true)
			}
		default:
			add(m[0], m[1], true)
		}
	}
	add(len(line), len(line), false)
	return out
}

// labCommon says a fragment proves nothing, however rare.
func labCommon(frag string) bool {
	if len(frag) < 5 || frag[0] == '-' || labEveryday[strings.ToLower(frag)] {
		return true
	}
	if ip, err := netip.ParseAddr(frag); err == nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified()
	}
	return reLabFigure.MatchString(frag) // a date, a version, a size
}

// ---------- the pieces ----------

type labPieceLine struct {
	Parts []labPart `json:"parts"`
	Chain []string  `json:"chain,omitempty"` // for a line that had to be decoded
}

type labPiece struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Strain bool           `json:"strain"`
	Traps  []string       `json:"traps"`
	IPs    []string       `json:"-"`
	Lines  []labPieceLine `json:"lines"`
	near   string
	chains [][]string // the ones that opened something
}

// labPieceOf reads a find or a strain as Trace sees it: its steps, and what was
// decoded of them.
func (b *brain) labPieceOf(id string) *labPiece {
	p := &labPiece{ID: id}
	var steps []string
	var dec []labDecoded
	if st := b.labStrainByID(id); st != nil {
		p.Name, p.Strain, p.IPs, steps, dec = st.Name, true, slices.Clone(st.IPs), st.Steps, st.Decoded
		for t := range st.Traps {
			p.Traps = append(p.Traps, t)
		}
		slices.Sort(p.Traps)
	} else if i := slices.IndexFunc(b.lab.Finds, func(f *labFind) bool { return f.ID == id }); i >= 0 {
		f := b.lab.Finds[i]
		p.Name, p.Traps, p.IPs, p.near, steps, dec = f.Title, []string{f.Trap}, []string{f.IP}, f.Near, f.Steps, f.Decoded
	} else {
		return nil
	}
	layers := labLayers(steps, dec)
	for i, s := range steps {
		p.Lines = append(p.Lines, labPieceLine{Parts: labSplit(s)})
		for _, d := range layers {
			if d.Step != i {
				continue
			}
			p.chains = append(p.chains, d.Chain)
			for _, l := range strings.Split(strings.TrimSpace(d.Text), "\n") {
				if l != "" {
					p.Lines = append(p.Lines, labPieceLine{labSplit(l), d.Chain})
				}
			}
		}
	}
	return p
}

func (p *labPiece) has(frag string) bool {
	return slices.ContainsFunc(p.Lines, func(l labPieceLine) bool { return slices.Contains(l.Parts, labPart{frag, true}) })
}

// ---------- who else ----------

// labWhoUses counts, in the logs, the attackers who used a fragment, encoded or
// not, and all those who left any text. The chains are those the operator used:
// what they opened by hand is opened here too. Those skip names are not counted.
func labWhoUses(ctx context.Context, shellLog, luresLog, frag string, chains [][]string, skip func(ip string) bool) (others, checked int) {
	all, use, out := map[string]bool{}, map[string]bool{}, map[string]bool{}
	under := map[[32]byte]bool{} // the same payload comes from many addresses: opened once
	in := func(text string) bool {
		return strings.Contains(text, frag) && slices.Contains(labSplit(text), labPart{frag, true})
	}
	labEachLog(shellLog, luresLog, func(_ time.Time, _, ip, text string) {
		if ip == "" || use[ip] || out[ip] || ctx.Err() != nil || strings.TrimSpace(text) == "" {
			return
		}
		if !all[ip] {
			if skip(ip) {
				out[ip] = true
				return
			}
			all[ip] = true
		}
		if in(text) {
			use[ip] = true
			return
		}
		if text = cutChars(text, labPeelMax); !labEncoded(text) {
			return
		}
		key := sha256.Sum256([]byte(text))
		hit, known := under[key]
		if !known {
			hit = in(labPeelAuto(text, chains...))
			under[key] = hit
		}
		if hit {
			use[ip] = true
		}
	})
	return len(use), len(all)
}

// ---------- the links ----------

const (
	labFirstTryXP = 30
	labLinkXP     = 10
	labWeak       = 100 // one other attacker in this many still leaves a weak clue
)

// labLink joins two pieces by the fragment they share.
type labLink struct {
	A    string `json:"a"`
	B    string `json:"b"`
	Frag string `json:"frag"`
	T    string `json:"t"`
}

// labAnswer is what a fragment proves about two pieces: "holds", "weak", "many"
// (too many others use it), "common", "one-side", or "tied" for a pair already
// joined by an address or by a verdict.
type labAnswer struct {
	Kind    string `json:"kind"`
	Others  int    `json:"others"`
	Checked int    `json:"checked"`
	XP      int    `json:"xp"`
}

func labPair(a, c string) string { return min(a, c) + "|" + max(a, c) }

func (b *brain) labLinked(a, c string) bool {
	return slices.ContainsFunc(b.lab.Links, func(l labLink) bool { return labPair(l.A, l.B) == labPair(a, c) })
}

func labTied(p, q *labPiece) bool {
	return p.near == q.ID || q.near == p.ID || slices.ContainsFunc(p.IPs, func(ip string) bool { return slices.Contains(q.IPs, ip) })
}

// labTrace checks a fragment and, when it holds, links the two pieces. Unlike
// the rest of the lab it takes b.mu by itself: it lets go of it while it reads
// the logs, so the dashboard keeps answering.
func (b *brain) labTrace(ctx context.Context, a, c, frag string) (labAnswer, error) {
	both := func() (p, q *labPiece, err error) {
		if p, q = b.labPieceOf(a), b.labPieceOf(c); p == nil || q == nil {
			err = errLabGone
		}
		return
	}
	if a == c {
		return labAnswer{}, labBad("pick two different pieces")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	p, q, err := both()
	if err != nil {
		return labAnswer{}, err
	}
	r := labAnswer{Kind: "holds"}
	switch {
	case labTied(p, q):
		return labAnswer{Kind: "tied"}, nil
	case !p.has(frag) || !q.has(frag):
		r.Kind = "one-side"
	case labCommon(frag):
		r.Kind = "common"
	default:
		ours := map[string]bool{}
		for _, ip := range append(slices.Clone(p.IPs), q.IPs...) {
			ours[ip] = true
		}
		skip := func(ip string) bool {
			if ours[ip] {
				return true
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.allowed(ip)
		}
		chains := append(slices.Clone(p.chains), q.chains...)
		b.mu.Unlock()
		b.labLogs.Lock()
		r.Others, r.Checked = labWhoUses(ctx, b.cfg.BeelzebubLog, b.cfg.LuresLog, frag, chains, skip)
		b.labLogs.Unlock()
		b.mu.Lock()
		if ctx.Err() != nil { // the page is gone: a count cut short proves nothing
			return labAnswer{}, ctx.Err()
		}
		if p, q, err = both(); err != nil { // closed in the meantime
			return labAnswer{}, err
		}
		switch {
		case r.Checked == 0:
			return labAnswer{}, labBad("there is nobody else in the logs to compare with")
		case r.Others*labWeak > r.Checked:
			r.Kind = "many"
		case r.Others > 0:
			r.Kind = "weak"
		}
	}
	if b.labLinked(a, c) {
		return r, nil
	}
	pair := labPair(a, c)
	b.lab.Tries[pair]++
	b.labDirty = true
	if r.Kind != "holds" {
		return r, nil
	}
	if r.XP = labLinkXP; b.lab.Tries[pair] == 1 {
		r.XP = labFirstTryXP
	}
	delete(b.lab.Tries, pair)
	b.lab.Links = append(b.lab.Links, labLink{a, c, frag, time.Now().UTC().Format(time.RFC3339)})
	b.labTidy()
	b.lab.XP += r.XP
	b.addXP("lab", r.XP)
	g := b.game()
	g.LabLinks = max(g.LabLinks, len(b.lab.Links))
	if !slices.ContainsFunc(p.Traps, func(t string) bool { return slices.Contains(q.Traps, t) }) {
		g.LabCross = 1
	}
	b.checkAchievements()
	b.labChanged()
	return r, nil
}

// labMoved follows a find into its strain, or drops what hung on it when to is "".
func (b *brain) labMoved(from, to string) {
	var links []labLink
	seen := map[string]bool{}
	for _, l := range b.lab.Links {
		if l.A == from {
			l.A = to
		}
		if l.B == from {
			l.B = to
		}
		if pair := labPair(l.A, l.B); l.A != "" && l.B != "" && l.A != l.B && !seen[pair] {
			seen[pair] = true
			links = append(links, l)
		}
	}
	b.lab.Links = links
	for pair, n := range b.lab.Tries {
		x, y, _ := strings.Cut(pair, "|")
		if x != from && y != from {
			continue
		}
		delete(b.lab.Tries, pair)
		if x == from {
			x = y
		}
		if to != "" && x != to && !b.labLinked(x, to) {
			b.lab.Tries[labPair(x, to)] = max(b.lab.Tries[labPair(x, to)], n)
		}
	}
	if name := b.lab.Names[from]; to != "" && b.lab.Names[to] == "" && name != "" {
		b.lab.Names[to] = name
	}
	delete(b.lab.Names, from)
	b.labTidy()
}

// labGroup is a set of pieces joined by links, directly or through others.
type labGroup struct {
	Name   string   `json:"name"`
	Pieces []string `json:"pieces"`
}

// labGroups lists the groups, the one with the oldest link first. A group goes
// by the name closest to its oldest link.
func (b *brain) labGroups() []labGroup {
	out := []labGroup{}
	done := map[string]bool{}
	for _, l := range b.lab.Links {
		if done[l.A] {
			continue
		}
		g := labGroup{Pieces: []string{l.A}}
		done[l.A] = true
		for i := 0; i < len(g.Pieces); i++ {
			for _, m := range b.lab.Links {
				for _, e := range [][2]string{{m.A, m.B}, {m.B, m.A}} {
					if e[0] == g.Pieces[i] && !done[e[1]] {
						done[e[1]] = true
						g.Pieces = append(g.Pieces, e[1])
					}
				}
			}
		}
		for _, m := range b.lab.Links {
			if g.Name == "" && slices.Contains(g.Pieces, m.A) {
				if g.Name = b.lab.Names[m.A]; g.Name == "" {
					g.Name = b.lab.Names[m.B]
				}
			}
		}
		out = append(out, g)
	}
	return out
}

// labTidy gives every piece the name of its group, and forgets the others.
func (b *brain) labTidy() {
	names := map[string]string{}
	for _, g := range b.labGroups() {
		for _, id := range g.Pieces {
			if g.Name != "" {
				names[id] = g.Name
			}
		}
	}
	b.lab.Names = names
}

func (b *brain) labNameGroup(id, name string) error {
	name = strings.Join(strings.Fields(name), " ")
	if utf8.RuneCountInString(name) > labNameMax {
		return labBad(fmt.Sprintf("the name is longer than %d characters", labNameMax))
	}
	for _, g := range b.labGroups() {
		if slices.Contains(g.Pieces, id) {
			for _, p := range g.Pieces {
				b.lab.Names[p] = name
			}
			b.labTidy()
			b.labChanged()
			return nil
		}
	}
	return errLabGone
}

// labTies are the pairs that need no player: they share an address, or one is a
// variant of the other.
func (b *brain) labTies() [][2]string {
	out, seen, at := [][2]string{}, map[string]bool{}, map[string][]string{}
	add := func(x, y string) {
		if pair := labPair(x, y); x != y && !seen[pair] {
			seen[pair] = true
			out = append(out, [2]string{x, y})
		}
	}
	meet := func(id, ip string) {
		for _, other := range at[ip] {
			add(other, id)
		}
		at[ip] = append(at[ip], id)
	}
	for _, st := range b.lab.Strains {
		for _, ip := range st.IPs {
			meet(st.ID, ip)
		}
	}
	for _, f := range b.lab.Finds {
		meet(f.ID, f.IP)
		if b.labStrainByID(f.Near) != nil {
			add(f.Near, f.ID)
		}
	}
	return out
}
