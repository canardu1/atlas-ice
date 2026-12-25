package main

import (
	"net"
	"slices"
)

// localIPs are the addresses of this machine's network cards.
func localIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP)
		}
	}
	return out
}

// isSelf says ip is this server. A program on the machine that opens one of the
// traps looks like any thief, but a ban on 127.0.0.1, or on the server's own
// public address, cuts the brain, CrowdSec and the web server off from each other.
func (b *brain) isSelf(ip string) bool { return b.selfCheck()(ip) }

// selfCheck reads the machine's addresses once, for whoever has many to look at.
func (b *brain) selfCheck() func(string) bool {
	own := b.selfIPs()
	return func(ip string) bool {
		p := net.ParseIP(ip)
		return p != nil && (p.IsLoopback() || p.IsUnspecified() || slices.ContainsFunc(own, p.Equal))
	}
}

// dropSelf takes the server out of the attackers an earlier version saved: a request
// made on the machine itself got a name, a species and a ban of its own.
func (b *brain) dropSelf() {
	self := b.selfCheck()
	for ip, p := range b.S.Profiles {
		if !self(ip) {
			continue
		}
		delete(b.S.Profiles, ip)
		for id := range p.Counted {
			st := b.S.Species[id]
			if st == nil {
				continue
			}
			if st.Count--; st.Count <= 0 {
				delete(b.S.Species, id)
			} else if st.Latest == cardName(ip, id) {
				st.Latest = b.latestOf(id)
			}
		}
		if b.S.Bans > 0 && slices.ContainsFunc(p.Timeline, func(t Beat) bool { return t.Msg == banMsg }) {
			b.S.Bans--
		}
	}
	for _, d := range b.S.Decoys {
		n := len(d.Recent)
		d.Recent = slices.DeleteFunc(d.Recent, func(h DecoyHit) bool { return self(h.IP) })
		n -= len(d.Recent)
		d.Hits, d.Big = max(0, d.Hits-n), max(0, d.Big-n)
	}
}

// latestOf names the last attacker seen of one species.
func (b *brain) latestOf(id string) string {
	name, last := "", ""
	for ip, p := range b.S.Profiles {
		if p.Counted[id] && p.Last > last {
			name, last = cardName(ip, id), p.Last
		}
	}
	return name
}
