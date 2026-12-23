package main

// The bulletin: finds that point to the same hands are one case. What ties them
// is always said, and is a clue, not proof of who they are: scripts get copied.

import (
	"slices"
	"strings"
)

// labMarkWhy says what a mark is, in the words of the page.
var labMarkWhy = map[string]string{"host": "same server", "key": "same SSH key", "folder": "same made-up folder", "ip": "same attacker address", "link": "linked by you", "like": "almost the same commands"}

type labCaseOf struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Why  string `json:"why"`
}

type labCase struct {
	IDs    []string   `json:"ids"` // the finds, the latest first
	Traps  []string   `json:"traps"`
	Say    string     `json:"say"`
	Path   []string   `json:"path"`
	Hosts  []labHost  `json:"hosts"`
	Drops  []string   `json:"drops"`
	Why    []string   `json:"why"` // what ties the finds together
	Worth  bool       `json:"worth"`
	Visits int        `json:"visits"`
	IPs    int        `json:"ips"`
	First  string     `json:"first"`
	Last   string     `json:"last"`
	Strain *labCaseOf `json:"strain,omitempty"` // a named attack it looks like
}

// brief is worked out once: again only after something was decoded.
func (f *labFind) brief() *labBrief {
	if f.said == nil {
		b := labBriefOf(f.Steps, labLayers(f.Steps, f.Decoded))
		f.said = &b
	}
	return f.said
}

func (st *labStrain) brief() *labBrief {
	if st.said == nil {
		b := labBriefOf(st.Steps, labLayers(st.Steps, st.Decoded))
		st.said = &b
	}
	return st.said
}

func (f *labFind) last() string { return max(f.T, f.Last) }

// labHostsOut leaves out the operator's own servers: attackers name them too.
func (b *brain) labHostsOut(in []labHost) []labHost {
	return slices.DeleteFunc(slices.Clone(in), func(h labHost) bool { return b.allowed(h.Host) })
}

// labMeet adds servers to a list, one entry a server.
func labMeet(to, from []labHost) []labHost {
	for _, h := range from {
		i := slices.IndexFunc(to, func(x labHost) bool { return x.Host == h.Host })
		if i < 0 {
			h.Files, h.Ports = slices.Clone(h.Files), slices.Clone(h.Ports)
			to = append(to, h)
			continue
		}
		for _, f := range h.Files {
			if !slices.Contains(to[i].Files, f) && len(to[i].Files) < labFilesMax {
				to[i].Files = append(to[i].Files, f)
			}
		}
		for _, p := range h.Ports {
			if !slices.Contains(to[i].Ports, p) {
				to[i].Ports = append(to[i].Ports, p)
			}
		}
	}
	return to
}

// labCases groups the waiting finds: the ones worth a look first, the latest on top.
func (b *brain) labCases() []labCase {
	finds := b.lab.Finds
	up := make([]int, len(finds)) // which find leads the case of each
	for i := range up {
		up[i] = i
	}
	top := func(i int) int {
		for up[i] != i {
			i = up[i]
		}
		return i
	}
	at, byID, why := map[string]int{}, map[string]int{}, map[int]map[string]bool{}
	type tie struct {
		i    int
		kind string
	}
	var ties []tie
	join := func(i, j int, kind string) {
		up[top(j)] = top(i)
		ties = append(ties, tie{i, kind})
	}
	for i, f := range finds {
		byID[f.ID] = i
		for _, m := range append([]string{"ip:" + f.IP}, f.brief().marks...) {
			if j, ok := at[m]; ok {
				kind, _, _ := strings.Cut(m, ":")
				join(j, i, kind)
			} else {
				at[m] = i
			}
		}
	}
	for _, l := range b.lab.Links {
		i, ok := byID[l.A]
		if j, ok2 := byID[l.B]; ok && ok2 {
			join(i, j, "link")
		}
	}
	for _, t := range ties {
		i := top(t.i)
		if why[i] == nil {
			why[i] = map[string]bool{}
		}
		why[i][t.kind] = true
	}
	groups := map[int][]*labFind{}
	for i, f := range finds {
		groups[top(i)] = append(groups[top(i)], f)
	}
	out := []labCase{}
	for lead, fs := range groups {
		slices.SortStableFunc(fs, func(x, y *labFind) int { return strings.Compare(y.T, x.T) })
		c := labCase{Hosts: []labHost{}, Drops: []string{}, Why: []string{}, First: fs[len(fs)-1].T}
		var facts []labFacts
		ips := map[string]bool{}
		for _, f := range fs {
			c.IDs = append(c.IDs, f.ID)
			if !slices.Contains(c.Traps, f.Trap) {
				c.Traps = append(c.Traps, f.Trap)
			}
			c.Visits += 1 + f.Seen
			c.Last = max(c.Last, f.last())
			ips[f.IP] = true
			for _, ip := range f.IPs {
				ips[ip] = true
			}
			facts = append(facts, f.brief().facts)
			c.Hosts = labMeet(c.Hosts, b.labHostsOut(f.brief().Hosts))
			for _, p := range f.brief().Drops {
				if !slices.Contains(c.Drops, p) && len(c.Drops) < 3 {
					c.Drops = append(c.Drops, p)
				}
			}
			if c.Strain == nil {
				c.Strain = b.labCaseStrain(f)
			}
		}
		for _, k := range []string{"key", "host", "folder", "ip", "link"} {
			if why[lead][k] {
				c.Why = append(c.Why, labMarkWhy[k])
			}
		}
		slices.Sort(c.Traps)
		all := labJoin(facts...)
		c.IPs, c.Say, c.Path = len(ips), labSay(all), labPath(all)
		c.Worth = all.strong() || len(c.Traps) > 1
		out = append(out, c)
	}
	slices.SortFunc(out, func(x, y labCase) int {
		switch {
		case x.Worth != y.Worth:
			if x.Worth {
				return -1
			}
			return 1
		case x.Last != y.Last:
			return strings.Compare(y.Last, x.Last)
		}
		return strings.Compare(x.IDs[0], y.IDs[0])
	})
	return out
}

// labCaseStrain is the named attack a find looks like, and why.
func (b *brain) labCaseStrain(f *labFind) *labCaseOf {
	if st := b.labStrainByID(f.Near); st != nil {
		return &labCaseOf{st.ID, st.Name, labMarkWhy["like"]}
	}
	for _, st := range b.lab.Strains {
		if b.labLinked(f.ID, st.ID) {
			return &labCaseOf{st.ID, st.Name, labMarkWhy["link"]}
		}
		for _, m := range append(slices.Clone(st.Marks), st.brief().marks...) {
			if slices.Contains(f.brief().marks, m) {
				kind, _, _ := strings.Cut(m, ":")
				return &labCaseOf{st.ID, st.Name, labMarkWhy[kind]}
			}
		}
		if slices.Contains(st.IPs, f.IP) {
			return &labCaseOf{st.ID, st.Name, labMarkWhy["ip"]}
		}
	}
	return nil
}

// labServer is one line of the list to copy into a firewall.
type labServer struct {
	labHost
	Traps []string `json:"traps"`
	Last  string   `json:"last"`
	Name  string   `json:"name,omitempty"` // the named attack that uses it
}

// labServers lists the servers malware comes from, the latest seen first.
// Services everybody uses are not there: blocking them would hurt.
func (b *brain) labServers() []labServer {
	out := []labServer{}
	add := func(hosts []labHost, traps []string, last, name string) {
		for _, h := range b.labHostsOut(hosts) {
			if h.Shared {
				continue
			}
			i := slices.IndexFunc(out, func(s labServer) bool { return s.Host == h.Host })
			if i < 0 {
				i = len(out)
				out = append(out, labServer{labHost: labMeet(nil, []labHost{h})[0]})
			}
			s := &out[i]
			s.labHost = labMeet([]labHost{s.labHost}, []labHost{h})[0]
			for _, t := range traps {
				if !slices.Contains(s.Traps, t) {
					s.Traps = append(s.Traps, t)
				}
			}
			slices.Sort(s.Traps)
			s.Last = max(s.Last, last)
			if s.Name == "" {
				s.Name = name
			}
		}
	}
	for _, st := range b.lab.Strains {
		var traps []string
		for t := range st.Traps {
			traps = append(traps, t)
		}
		add(append(slices.Clone(st.Hosts), st.brief().Hosts...), traps, st.Last, st.Name)
	}
	for _, f := range b.lab.Finds {
		add(f.brief().Hosts, []string{f.Trap}, f.last(), "")
	}
	slices.SortStableFunc(out, func(x, y labServer) int { return strings.Compare(y.Last, x.Last) })
	return out
}
