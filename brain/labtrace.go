package main

// Trace: the operator picks two pieces of the lab, finds or strains, and points
// at the fragment that gives them away. The answer comes from the logs still on
// disk: a fragment only links two pieces when nobody else uses it.
//
// The families (intel.go) link addresses by themselves. This links scripts, by
// hand, and says why a clue does not hold.

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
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
	for i, s := range steps {
		p.Lines = append(p.Lines, labPieceLine{Parts: labSplit(s)})
		for _, d := range dec {
			if d.Step != i {
				continue
			}
			for _, l := range strings.Split(strings.TrimSpace(labDecodedText(s, d.Chain)), "\n") {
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
// not, and all those who left any text. Those in skip are not counted.
func labWhoUses(shellLog, luresLog, frag string, skip map[string]bool) (others, checked int) {
	all, use := map[string]bool{}, map[string]bool{}
	in := func(text string) bool {
		return strings.Contains(text, frag) && slices.Contains(labSplit(text), labPart{frag, true})
	}
	labEachLog(shellLog, luresLog, func(_ time.Time, _, ip, text string) {
		if ip == "" || skip[ip] || strings.TrimSpace(text) == "" {
			return
		}
		all[ip] = true
		if !use[ip] && (in(text) || labEncoded(text) && in(labPeelAuto(text))) {
			use[ip] = true
		}
	})
	return len(use), len(all)
}
