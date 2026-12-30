package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// The security of the real systems. A root helper (scripts/perimeter.py) reads the logs
// every minute and leaves a summary in its own directory. The brain can read it but not
// change it, so whoever broke into the dashboard could not silence an alarm. The brain adds
// the one thing it knows better: which of those addresses also met a trap.

const (
	perimeterStale = 5 * time.Minute
	perimeterMax   = 4 << 20
	crossMax       = 40
	refusedMax     = 30
)

// perimeterFile is the summary. The brain passes most of it on as it is.
type perimeterFile struct {
	V      int             `json:"v"`
	Now    int64           `json:"now"`
	Since  int64           `json:"since"`
	SSH    json.RawMessage `json:"ssh"`
	Shield json.RawMessage `json:"shield"`
	AV     json.RawMessage `json:"av"`
	Patch  json.RawMessage `json:"patch"`
	Certs  json.RawMessage `json:"certs"`
	Trip   json.RawMessage `json:"trip"`
	Alerts []machineAlert  `json:"alerts"`
	// address -> real service -> times, first, last (unix)
	Touched map[string]map[string][3]int64 `json:"touched"`
	// address turned away by the real SSH -> times, first, last (unix), 1 if it also logged in
	Refused map[string][4]int64 `json:"refused"`
}

type crossService struct {
	ID   string `json:"id"`
	N    int64  `json:"n"`
	Last int64  `json:"last"`
}

// crossing is an attacker seen both by a trap and by a real service.
type crossing struct {
	IP        string         `json:"ip"`
	Name      string         `json:"name"`
	Species   string         `json:"species"`
	CC        string         `json:"cc"`
	Country   string         `json:"country"`
	Traps     int            `json:"traps"`
	TrapFirst bool           `json:"trapFirst"`
	Last      int64          `json:"last"`
	Services  []crossService `json:"services"`
}

// refusal is an address the real SSH turned away.
type refusal struct {
	IP    string `json:"ip"`
	N     int64  `json:"n"`
	First int64  `json:"first"`
	Last  int64  `json:"last"`
	Own   bool   `json:"own"`     // the same address also logged in: most likely the owner
	Allow bool   `json:"allowed"` // on the owner's allowlist
	Who   string `json:"who"`     // a research scanner by name, or whose network it is
	Scan  bool   `json:"scan"`
	CC    string `json:"cc"`
	Order string `json:"order"` // where it had been before (trail.order)
}

type perimeterView struct {
	State  string          `json:"state"` // ok, stale, broken, missing, off
	Now    int64           `json:"now"`
	Since  int64           `json:"since"`
	SSH    json.RawMessage `json:"ssh,omitempty"`
	Shield json.RawMessage `json:"shield,omitempty"`
	AV     json.RawMessage `json:"av,omitempty"`
	Patch  json.RawMessage `json:"patch,omitempty"`
	Certs  json.RawMessage `json:"certs,omitempty"`
	Trip   json.RawMessage `json:"trip,omitempty"`
	Alerts []machineAlert  `json:"alerts"`
	Real   int             `json:"real"` // addresses that touched a real service in 7 days
	Both   int             `json:"both"` // of these, how many also met a trap
	Cross  []crossing      `json:"cross"`

	Refused    []refusal `json:"refused"`    // the latest, those from the fake shell first
	RefusedAll int       `json:"refusedAll"` // how many addresses in all
}

func readPerimeter(path string) (*perimeterFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var p perimeterFile
	if err := json.NewDecoder(io.LimitReader(f, perimeterMax)).Decode(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (b *brain) perimeterView(now time.Time) perimeterView {
	v := perimeterView{State: "ok", Alerts: []machineAlert{}, Cross: []crossing{}, Refused: []refusal{}}
	if b.cfg.PerimeterOff {
		v.State = "off"
		return v
	}
	p, err := readPerimeter(b.cfg.PerimeterFile)
	switch {
	case os.IsNotExist(err):
		v.State = "missing"
		return v
	case err != nil || p.V != 1:
		v.State = "broken"
		v.Alerts = append(v.Alerts, machineAlert{"bad", "The summary of the collector cannot be read"})
		return v
	}
	v.Now, v.Since, v.SSH, v.Shield, v.AV, v.Patch, v.Certs, v.Trip = p.Now, p.Since, p.SSH, p.Shield, p.AV, p.Patch, p.Certs, p.Trip
	if now.Sub(time.Unix(p.Now, 0)) > perimeterStale {
		// silence is an alarm too: stopping the collector is the first thing an intruder would do
		v.State = "stale"
		v.Alerts = append(v.Alerts, machineAlert{"bad", "The collector stopped sending readings"})
	}
	v.Alerts = append(v.Alerts, p.Alerts...)

	ips := make([]string, 0, len(p.Touched)+len(p.Refused))
	for ip := range p.Touched {
		ips = append(ips, ip)
	}
	for ip := range p.Refused {
		ips = append(ips, ip)
	}
	trails := b.hist.trailOf(ips)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refusals(&v, p, trails, now)
	v.Real = len(p.Touched)
	for ip, svcs := range p.Touched {
		tr := b.fullTrail(ip, trails[ip])
		if tr.First == 0 {
			continue
		}
		c := crossing{IP: ip, CC: b.geo[ip].CC, Country: b.geo[ip].Name}
		if pr := b.S.Profiles[ip]; pr != nil {
			c = crossing{IP: ip, Name: pr.Name, Species: pr.Species, CC: pr.CC, Country: pr.Country, Traps: pr.Traps}
		}
		first := int64(0)
		for id, t := range svcs {
			c.Services = append(c.Services, crossService{id, t[0], t[2]})
			if first == 0 || t[1] < first {
				first = t[1]
			}
			c.Last = max(c.Last, t[2])
		}
		sort.Slice(c.Services, func(i, j int) bool {
			a, z := c.Services[i], c.Services[j]
			return a.Last > z.Last || a.Last == z.Last && a.ID < z.ID
		})
		c.TrapFirst = tr.First <= first
		v.Cross = append(v.Cross, c)
	}
	v.Both = len(v.Cross)
	sort.Slice(v.Cross, func(i, j int) bool {
		a, z := v.Cross[i], v.Cross[j]
		return a.Last > z.Last || a.Last == z.Last && a.IP < z.IP
	})
	if len(v.Cross) > crossMax {
		v.Cross = v.Cross[:crossMax]
	}
	return v
}

// refusals lists who the real SSH turned away, and raises an alarm when somebody went there
// from the fake shell: it looked around, understood, and tried the real one. Call with b.mu held.
func (b *brain) refusals(v *perimeterView, p *perimeterFile, trails map[string]trail, now time.Time) {
	fresh := 0
	for ip, t := range p.Refused {
		r := refusal{IP: ip, N: t[0], First: t[1], Last: t[2], Own: t[3] != 0, Allow: b.allowed(ip), CC: b.geo[ip].CC}
		if !r.Allow { // the owner trying the traps is no news
			r.Order = b.fullTrail(ip, trails[ip]).order(r.First, r.Last)
		}
		if fromShell(r.Order) && now.Unix()-r.Last < 86400 {
			fresh++
		}
		v.Refused = append(v.Refused, r)
	}
	if fresh > 0 {
		who := "1 address"
		if fresh > 1 {
			who = fmt.Sprintf("%d addresses", fresh)
		}
		v.Alerts = append(v.Alerts, machineAlert{"warn", who + " went from the fake shell to your real SSH"})
	}
	v.RefusedAll = len(v.Refused)
	sort.Slice(v.Refused, func(i, j int) bool {
		a, z := v.Refused[i], v.Refused[j]
		if s := fromShell(a.Order); s != fromShell(z.Order) {
			return s
		}
		return a.Last > z.Last || a.Last == z.Last && a.IP < z.IP
	})
	v.Refused = v.Refused[:min(len(v.Refused), refusedMax)]
	for i := range v.Refused {
		r := &v.Refused[i]
		a, ok := publicAddr(r.IP)
		if !ok || r.Own || r.Allow { // the owner's own address is asked about to nobody
			continue
		}
		n := b.cachedNet(a)
		if n == nil {
			b.askNet(r.IP, now)
			continue
		}
		r.Who, r.Scan = netOwner(n)
		if r.CC == "" || r.CC == "??" {
			r.CC = strings.ToUpper(n.Country)
		}
	}
}

// fromShell: it had been in the fake shell when it last came to the real service.
func fromShell(order string) bool { return order == "shell" || order == "back" }

// askNet asks whose network it is, in the background: the page has it a minute later.
// An address nobody answers for is not asked again for an hour. Call with b.mu held.
func (b *brain) askNet(ip string, now time.Time) {
	for k, t := range b.netAsked {
		if now.Sub(t) > time.Hour {
			delete(b.netAsked, k)
		}
	}
	if _, ok := b.netAsked[ip]; ok {
		return
	}
	if b.netAsked == nil {
		b.netAsked = map[string]time.Time{}
	}
	b.netAsked[ip] = now
	b.queueNet(ip)
}

// netOwner names a network for a reader, and tells the research scanners apart.
func netOwner(n *NetInfo) (string, bool) {
	if d := researchNet(n); d != "" {
		return cmp.Or(researchNames[d], d), true
	}
	return cmp.Or(n.Org, n.Name), false
}

type realService struct {
	ID      string `json:"id"`
	N       int64  `json:"n"`
	First   int64  `json:"first"`
	Last    int64  `json:"last"`
	Refused bool   `json:"refused"` // logins turned away; otherwise blocked attacks
}

// realPath is what one address did on the real services, and where it had been before.
type realPath struct {
	Services  []realService `json:"services"` // in the order it came to them
	Own       bool          `json:"own"`
	Allowed   bool          `json:"allowed"`
	Order     string        `json:"order"`
	TrapFirst int64         `json:"trapFirst"`
	TrapLast  int64         `json:"trapLast"`
	Shell     int64         `json:"shell"`
	Since     string        `json:"since"` // how far back the event log goes
}

// realPathOf answers nil for an address that touched no real service in 7 days.
// It reads files: never call it with b.mu held.
func (b *brain) realPathOf(ip string) *realPath {
	if b.cfg.PerimeterOff || ip == "" {
		return nil
	}
	p, err := readPerimeter(b.cfg.PerimeterFile)
	if err != nil || p.V != 1 {
		return nil
	}
	r := &realPath{Since: b.hist.since()}
	if t, ok := p.Refused[ip]; ok {
		r.Services, r.Own = append(r.Services, realService{"ssh", t[0], t[1], t[2], true}), t[3] != 0
	}
	for id, t := range p.Touched[ip] {
		if id != "ssh" || len(r.Services) == 0 || !r.Services[0].Refused {
			r.Services = append(r.Services, realService{id, t[0], t[1], t[2], false})
		}
	}
	if len(r.Services) == 0 {
		return nil
	}
	sort.Slice(r.Services, func(i, j int) bool {
		a, z := r.Services[i], r.Services[j]
		return a.First < z.First || a.First == z.First && a.ID < z.ID
	})
	last := int64(0)
	for _, s := range r.Services {
		last = max(last, s.Last)
	}
	t := b.hist.trailOf([]string{ip})[ip]
	b.mu.Lock()
	t, r.Allowed = b.fullTrail(ip, t), b.allowed(ip)
	b.mu.Unlock()
	r.Order, r.TrapFirst, r.TrapLast, r.Shell = t.order(r.Services[0].First, last), t.First, t.Last, t.Shell
	return r
}

func (b *brain) perimeterAPI(w http.ResponseWriter, r *http.Request) {
	j, err := json.Marshal(b.perimeterView(time.Now()))
	if err != nil {
		http.Error(w, "the summary of the collector cannot be read", http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.Write(j)
}
