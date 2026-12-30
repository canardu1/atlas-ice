package main

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// The tower of ICE City: how far attackers got inside the fake company, one floor for
// each fake server. Private page only: whoever is inside must not read where the way
// up is, or that somebody watches it.

const (
	floorWeek = 7 * 24 * time.Hour
	floorShow = 30   // addresses listed on a floor
	floorMax  = 5000 // addresses remembered on a floor
)

var floorNames = []string{"office", "nas-01", "vault-01"}

type floorWho struct {
	IP   string `json:"ip"`
	Name string `json:"name"`
	CC   string `json:"cc"`
	At   int64  `json:"at"` // last seen on that floor, to the minute
	Now  bool   `json:"now,omitempty"`
}

type floorView struct {
	Name string     `json:"name"`
	Now  int        `json:"now"`
	Week int        `json:"week"` // addresses in 7 days
	Ever bool       `json:"ever"`
	Who  []floorWho `json:"who"` // whoever is there first, then the latest
}

// floorOf is the floor of user@host, 1 for the server where everybody comes in.
func floorOf(host string) int {
	_, h, _ := strings.Cut(host, "@")
	return max(slices.Index(floorNames, h), 0) + 1
}

// floorSeen remembers that ip was on floor n. Call with b.mu held.
func (b *brain) floorSeen(ip string, n int, at time.Time) {
	if ip == "" || n < 1 || n > len(floorNames) || b.allowed(ip) || b.isSelf(ip) {
		return
	}
	c := b.city
	for len(c.Floors) < len(floorNames) {
		c.Floors = append(c.Floors, map[string]int64{})
	}
	if c.Floors[n-1] == nil {
		c.Floors[n-1] = map[string]int64{}
	}
	m := c.Floors[n-1]
	if _, known := m[ip]; !known && len(m) >= floorMax { // drop the oldest fifth
		ips := make([]string, 0, len(m))
		for x := range m {
			ips = append(ips, x)
		}
		slices.SortFunc(ips, func(x, y string) int { return cmp.Compare(m[x], m[y]) })
		for _, x := range ips[:floorMax/5] {
			delete(m, x)
		}
	}
	if t := at.Unix(); t > m[ip] {
		m[ip], c.dirty = t, true
	}
}

// shellEntry: somebody got a command line on the fake server.
func shellEntry(msg string) bool {
	return msg == "got into the fake shell" || strings.HasPrefix(msg, "direct command: ")
}

// floorEvent reads a floor out of an event on disk.
func (b *brain) floorEvent(ev Event, at time.Time) {
	n := 0
	switch {
	case shellEntry(ev.Msg):
		n = 1
	case ev.Msg == movedOn[1]:
		n = 2
	case ev.Msg == movedOn[2]:
		n = 3
	}
	b.floorSeen(ev.IP, n, at)
}

// floorsNow is the floor each visitor is on. Call with b.mu held.
func (b *brain) floorsNow(now time.Time) map[string]int {
	on := map[string]int{}
	for ip, d := range b.direct {
		if len(d.cmds) > 0 && now.Sub(d.last) < liveQuiet {
			on[ip] = 1
		}
	}
	for _, s := range b.sessions {
		last := s.start
		if n := len(s.times); n > 0 {
			last = s.times[n-1]
		}
		if s.oneOff || s.proto == "telnet" || now.Sub(last) > liveIdleMark {
			continue
		}
		on[s.ip] = max(on[s.ip], floorOf(s.at))
	}
	return on
}

// floorsView must be called with b.mu held.
func (b *brain) floorsView(now time.Time) []floorView {
	on, g := b.floorsNow(now), b.game()
	out := make([]floorView, len(floorNames))
	for i, name := range floorNames {
		v := floorView{Name: name, Who: []floorWho{}, Ever: i == 1 && g.SecondHosts > 0 || i == 2 && g.ThirdHosts > 0}
		if i < len(b.city.Floors) {
			for ip, at := range b.city.Floors[i] {
				if now.Sub(time.Unix(at, 0)) > floorWeek {
					delete(b.city.Floors[i], ip)
					b.city.dirty = true
					v.Ever = true
					continue
				}
				if b.allowed(ip) { // allowed after it was seen
					continue
				}
				v.Who = append(v.Who, floorWho{IP: ip, At: at / 60 * 60, Now: on[ip] == i+1})
			}
		}
		v.Week = len(v.Who)
		v.Ever = v.Ever || v.Week > 0
		for _, w := range v.Who {
			if w.Now {
				v.Now++
			}
		}
		slices.SortFunc(v.Who, func(a, z floorWho) int {
			if a.Now != z.Now {
				return map[bool]int{true: -1, false: 1}[a.Now]
			}
			return cmp.Or(cmp.Compare(z.At, a.At), cmp.Compare(a.IP, z.IP))
		})
		v.Who = v.Who[:min(len(v.Who), floorShow)]
		for j := range v.Who {
			w, species := &v.Who[j], ""
			if p := b.findProfile(w.IP); p != nil {
				species, w.CC = p.Species, p.CC
			}
			w.Name = cityName(w.IP, species)
		}
		out[i] = v
	}
	return out
}

// floorsTick tells the open private pages what changed. Call with b.mu held.
func (b *brain) floorsTick(now time.Time) {
	if len(b.clients) == 0 {
		return
	}
	v := b.floorsView(now)
	if j, _ := json.Marshal(v); string(j) != b.floorsLast {
		b.floorsLast = string(j)
		fanout(b.clients, "floors", v)
	}
}
