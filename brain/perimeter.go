package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sort"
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
	v := perimeterView{State: "ok", Alerts: []machineAlert{}, Cross: []crossing{}}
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

	b.mu.Lock()
	defer b.mu.Unlock()
	v.Real = len(p.Touched)
	for ip, svcs := range p.Touched {
		pr := b.S.Profiles[ip]
		if pr == nil {
			continue
		}
		c := crossing{IP: ip, Name: pr.Name, Species: pr.Species, CC: pr.CC, Country: pr.Country, Traps: pr.Traps}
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
		if t, err := time.Parse(time.RFC3339, pr.First); err == nil {
			c.TrapFirst = t.Unix() <= first
		}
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
