package main

// The machine deck: how the server itself is doing, next to the attacks it takes.
// Everything comes from /proc, the cgroups and statfs, which the brain can already read
// inside its sandbox. It is private: the load of the server would tell an attacker how
// well the attack is going. Only the ATLAS//ICE services are named; whatever else runs
// on the server is in the totals and nowhere else.

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	machineStep  = 5 * time.Second
	machineLive  = 60  // samples: 5 minutes
	machineHours = 168 // 7 days
	clockTicks   = 100 // USER_HZ, fixed at 100 on every architecture we ship for
	warnPct      = 85
	badPct       = 95
)

// the long-running services; the timers and one-shot helpers are not worth a tile
var machineServices = []struct{ ID, Name string }{
	{"brain", "Brain"}, {"shell", "AI shell"}, {"tarpit", "Tarpit"},
	{"lures", "Decoys"}, {"galah", "Galah"}, {"gopot", "go-pot"},
}

type machineHour struct {
	T    int64   `json:"t"` // unix time / 3600
	N    int     `json:"n"` // samples
	CPU  float64 `json:"cpu"`
	Max  float64 `json:"max"`
	Mem  float64 `json:"mem"`
	Disk float64 `json:"disk"` // bytes used, last sample
	RX   float64 `json:"rx"`   // bytes
	TX   float64 `json:"tx"`
}

type machineLivePt struct{ CPU, RX, TX float64 }

type machineAlert struct {
	Level string `json:"level"` // warn or bad
	Text  string `json:"text"`
}

type serviceView struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	State    string  `json:"state"` // up, down (enabled but not running), off (not enabled)
	CPU      float64 `json:"cpu"`   // percent of one core
	Mem      uint64  `json:"mem"`   // without the page cache
	Limit    uint64  `json:"limit"` // 0 = none
	Up       int64   `json:"up"`    // seconds
	Restarts int     `json:"restarts"`
	start    int64
}

type memView struct {
	Total     uint64 `json:"total"`
	Used      uint64 `json:"used"`
	Cache     uint64 `json:"cache"`
	SwapTotal uint64 `json:"swapTotal"`
	SwapUsed  uint64 `json:"swapUsed"`
}

type diskView struct {
	Total    uint64 `json:"total"`
	Used     uint64 `json:"used"`
	Free     uint64 `json:"free"`
	Trend    string `json:"trend"` // learning, steady, filling
	FillDays int    `json:"fillDays"`
}

type netView struct {
	RX float64 `json:"rx"` // bytes per second
	TX float64 `json:"tx"`
}

type hourView struct {
	T       int64    `json:"t"`
	CPU     *float64 `json:"cpu"` // null: no sample in that hour
	Max     float64  `json:"max"`
	RX      float64  `json:"rx"`
	TX      float64  `json:"tx"`
	Attacks int      `json:"attacks"`
}

type machineView struct {
	OK       bool           `json:"ok"`
	Now      int64          `json:"now"`
	Uptime   int64          `json:"uptime"`
	Load     [3]float64     `json:"load"`
	CPU      float64        `json:"cpu"`
	Cores    []float64      `json:"cores"`
	Mem      memView        `json:"mem"`
	Net      netView        `json:"net"`
	Disk     diskView       `json:"disk"`
	Live     [][3]float64   `json:"live"` // cpu, rx, tx, oldest first
	Hours    []hourView     `json:"hours"`
	Services []serviceView  `json:"services"`
	Alerts   []machineAlert `json:"alerts"`
}

type machine struct {
	mu   sync.Mutex
	root string // "" on a real server
	dir  string
	disk func() (total, used, free uint64, ok bool)

	prevAt         time.Time
	prevCPU        [][2]uint64 // busy, total; the whole machine first, then each core
	prevRX, prevTX uint64
	prevSvc        map[string]uint64 // CPU microseconds

	cur  machineView
	live []machineLivePt
	hist machineFile
}

// machineFile is what survives a restart (machine.json).
type machineFile struct {
	Hours    []machineHour      `json:"hours"`
	Starts   map[string]int64   `json:"starts"`   // last known start of each service
	Restarts map[string][]int64 `json:"restarts"` // when it started again
}

func newMachine(root, dir string) *machine {
	m := &machine{root: root, dir: dir, prevSvc: map[string]uint64{}}
	m.disk = func() (uint64, uint64, uint64, bool) {
		var s syscall.Statfs_t
		if syscall.Statfs(dir, &s) != nil {
			return 0, 0, 0, false
		}
		bs := uint64(s.Bsize)
		// as df does: the blocks kept for root are neither used nor free
		return uint64(s.Blocks) * bs, (uint64(s.Blocks) - uint64(s.Bfree)) * bs, uint64(s.Bavail) * bs, true
	}
	readJSON(filepath.Join(dir, "machine.json"), &m.hist)
	if m.hist.Starts == nil {
		m.hist.Starts = map[string]int64{}
	}
	if m.hist.Restarts == nil {
		m.hist.Restarts = map[string][]int64{}
	}
	return m
}

func (m *machine) save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	writeJSON(filepath.Join(m.dir, "machine.json"), m.hist)
}

func (m *machine) read(p string) string {
	b, _ := os.ReadFile(m.root + p)
	return string(b)
}

func (m *machine) readUint(p string) uint64 { // 0 for "max" and for a missing file
	n, _ := strconv.ParseUint(strings.TrimSpace(m.read(p)), 10, 64)
	return n
}

// field returns the number after a key in "key value" lines.
func field(s, key string) uint64 {
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == key {
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n
		}
	}
	return 0
}

func pct(part, whole float64) float64 {
	if whole <= 0 {
		return 0
	}
	return 100 * part / whole
}

func usedPct(d diskView) float64 { return pct(float64(d.Used), float64(d.Used+d.Free)) }

// tick takes one sample.
func (m *machine) tick(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	secs := now.Sub(m.prevAt).Seconds()
	first := m.prevAt.IsZero() || secs <= 0
	m.prevAt = now
	c := machineView{}

	stat := m.read("/proc/stat")
	cpus := parseCPU(stat)
	c.OK = len(cpus) > 1
	if !c.OK {
		m.cur = c
		return
	}
	same := !first && len(cpus) == len(m.prevCPU)
	for i, v := range cpus {
		p := 0.0
		if same && v[0] >= m.prevCPU[i][0] && v[1] > m.prevCPU[i][1] {
			p = math.Min(100, pct(float64(v[0]-m.prevCPU[i][0]), float64(v[1]-m.prevCPU[i][1])))
		}
		if i == 0 {
			c.CPU = p
		} else {
			c.Cores = append(c.Cores, p)
		}
	}
	m.prevCPU = cpus

	rx, tx := m.traffic()
	var dRX, dTX float64
	if !first && rx >= m.prevRX && tx >= m.prevTX {
		dRX, dTX = float64(rx-m.prevRX), float64(tx-m.prevTX)
		c.Net = netView{dRX / secs, dTX / secs}
	}
	m.prevRX, m.prevTX = rx, tx

	mi := m.read("/proc/meminfo")
	kb := func(k string) uint64 { return field(mi, k+":") << 10 }
	c.Mem = memView{Total: kb("MemTotal"), SwapTotal: kb("SwapTotal"), SwapUsed: kb("SwapTotal") - kb("SwapFree")}
	if av := kb("MemAvailable"); av <= c.Mem.Total {
		c.Mem.Used = c.Mem.Total - av
		if fr := kb("MemFree"); fr < av {
			c.Mem.Cache = av - fr
		}
	}
	fmt.Sscan(m.read("/proc/loadavg"), &c.Load[0], &c.Load[1], &c.Load[2])
	var up float64
	fmt.Sscan(m.read("/proc/uptime"), &up)
	c.Uptime = int64(up)
	c.Disk.Total, c.Disk.Used, c.Disk.Free, _ = m.disk()
	c.Services = m.services(now, int64(field(stat, "btime")), secs, first)
	m.cur = c

	if first {
		return // no rates yet: nothing to remember
	}
	m.live = append(m.live, machineLivePt{c.CPU, c.Net.RX, c.Net.TX})
	if len(m.live) > machineLive {
		m.live = m.live[len(m.live)-machineLive:]
	}
	hr := now.Unix() / 3600
	hs := m.hist.Hours
	if len(hs) == 0 || hs[len(hs)-1].T != hr {
		hs = append(hs, machineHour{T: hr})
	}
	h := &hs[len(hs)-1]
	n := float64(h.N)
	h.CPU = (h.CPU*n + c.CPU) / (n + 1)
	h.Mem = (h.Mem*n + pct(float64(c.Mem.Used), float64(c.Mem.Total))) / (n + 1)
	h.Max = math.Max(h.Max, c.CPU)
	h.Disk = float64(c.Disk.Used)
	h.RX += dRX
	h.TX += dTX
	h.N++
	i := 0
	for i < len(hs) && hs[i].T <= hr-machineHours {
		i++
	}
	m.hist.Hours = hs[i:]
}

// parseCPU returns busy and total jiffies, the "cpu" line first and then every core.
func parseCPU(stat string) [][2]uint64 {
	var out [][2]uint64
	for _, l := range strings.Split(stat, "\n") {
		f := strings.Fields(l)
		if len(f) < 6 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		var busy, total uint64
		for i, s := range f[1:min(len(f), 9)] { // guest time is already inside user time
			n, _ := strconv.ParseUint(s, 10, 64)
			total += n
			if i != 3 && i != 4 { // idle, iowait
				busy += n
			}
		}
		out = append(out, [2]uint64{busy, total})
	}
	return out
}

// traffic adds up the interfaces that hold a default route: loopback and the bridges
// of Docker would count the same bytes twice.
func (m *machine) traffic() (rx, tx uint64) {
	wan := map[string]bool{}
	for _, l := range strings.Split(m.read("/proc/net/route"), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[1] == "00000000" {
			wan[f[0]] = true
		}
	}
	for _, l := range strings.Split(m.read("/proc/net/dev"), "\n") {
		name, rest, ok := strings.Cut(l, ":")
		f := strings.Fields(rest)
		name = strings.TrimSpace(name)
		if !ok || len(f) < 9 || name == "lo" || (len(wan) > 0 && !wan[name]) {
			continue
		}
		a, _ := strconv.ParseUint(f[0], 10, 64)
		b, _ := strconv.ParseUint(f[8], 10, 64)
		rx, tx = rx+a, tx+b
	}
	return
}

// services reads the cgroup of each service. Without cgroup v2 there is nothing to say.
func (m *machine) services(now time.Time, boot int64, secs float64, first bool) []serviceView {
	const slice = "/sys/fs/cgroup/system.slice/"
	out := []serviceView{}
	if !fileExists(m.root + "/sys/fs/cgroup/cgroup.controllers") {
		return out
	}
	for _, d := range machineServices {
		unit := "atlas-ice-" + d.ID + ".service"
		s := serviceView{ID: d.ID, Name: d.Name, State: "off"}
		if _, err := os.Lstat(m.root + "/etc/systemd/system/multi-user.target.wants/" + unit); err == nil {
			s.State = "down"
		}
		// the oldest process is the service itself, the others are its children
		for _, pid := range strings.Fields(m.read(slice + unit + "/cgroup.procs")) {
			if t := startTicks(m.read("/proc/" + pid + "/stat")); t > 0 {
				if at := boot + t/clockTicks; s.start == 0 || at < s.start {
					s.start = at
				}
			}
		}
		if s.start > 0 {
			s.State = "up"
			s.Up = max(0, now.Unix()-s.start)
			usec := field(m.read(slice+unit+"/cpu.stat"), "usage_usec")
			if was, ok := m.prevSvc[d.ID]; ok && !first && usec >= was {
				s.CPU = float64(usec-was) / 1e4 / secs
			}
			m.prevSvc[d.ID] = usec
			s.Limit = m.readUint(slice + unit + "/memory.max")
			s.Mem = m.readUint(slice + unit + "/memory.current")
			// file cache fills the limit by itself and is given back on demand
			if c := field(m.read(slice+unit+"/memory.stat"), "inactive_file"); c < s.Mem {
				s.Mem -= c
			}
			// btime moves by a second when the clock is adjusted
			if was := m.hist.Starts[d.ID]; was == 0 || s.start > was+2 {
				if was != 0 {
					m.hist.Restarts[d.ID] = append(m.hist.Restarts[d.ID], now.Unix())
				}
				m.hist.Starts[d.ID] = s.start
			}
		}
		rs := m.hist.Restarts[d.ID]
		for len(rs) > 0 && (rs[0] < now.Unix()-machineHours*3600 || len(rs) > 1000) {
			rs = rs[1:]
		}
		m.hist.Restarts[d.ID] = rs
		out = append(out, s)
	}
	return out
}

// startTicks is field 22 of /proc/PID/stat. The name in brackets may hold anything.
func startTicks(stat string) int64 {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 20 {
		return 0
	}
	n, _ := strconv.ParseInt(f[19], 10, 64)
	return n
}

// diskForecast fits a line through the hourly disk usage. Under two days of data a log
// rotation or an update would pass for a trend.
func diskForecast(hs []machineHour, total, free float64) (string, int) {
	var n, sx, sy, sxx, sxy float64
	var from, to int64
	for _, h := range hs {
		if h.Disk <= 0 {
			continue
		}
		if n == 0 {
			from = h.T
		}
		to = h.T
		x, y := float64(h.T-from), h.Disk
		n, sx, sy, sxx, sxy = n+1, sx+x, sy+y, sxx+x*x, sxy+x*y
	}
	if n < 24 || to-from+1 < 48 {
		return "learning", 0
	}
	perDay := 24 * (n*sxy - sx*sy) / (n*sxx - sx*sx)
	if perDay < total*1e-5 {
		return "steady", 0
	}
	days := math.Round(free / perDay)
	if days > 3650 {
		return "steady", 0
	}
	return "filling", int(days)
}

func (m *machine) view(now time.Time, attacks []tlPoint) machineView {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.cur
	v.Now = now.Unix()
	v.Cores = append([]float64{}, v.Cores...)
	v.Services = append([]serviceView{}, v.Services...)
	v.Live = make([][3]float64, 0, len(m.live))
	avg := 0.0
	for _, p := range m.live {
		v.Live = append(v.Live, [3]float64{p.CPU, p.RX, p.TX})
		avg += p.CPU / float64(len(m.live))
	}

	hr := now.Unix() / 3600
	v.Hours = make([]hourView, machineHours)
	for i := range v.Hours {
		v.Hours[i].T = (hr - machineHours + 1 + int64(i)) * 3600
	}
	slot := func(t int64) int { return int(t - hr + machineHours - 1) }
	for _, h := range m.hist.Hours {
		if i := slot(h.T); i >= 0 && i < machineHours {
			cpu := h.CPU
			o := &v.Hours[i]
			o.CPU, o.Max, o.RX, o.TX = &cpu, h.Max, h.RX, h.TX
		}
	}
	for _, a := range attacks {
		if i := slot(int64(a[0]) / 3600); i >= 0 && i < machineHours {
			v.Hours[i].Attacks++
		}
	}
	v.Disk.Trend, v.Disk.FillDays = diskForecast(m.hist.Hours, float64(v.Disk.Total), float64(v.Disk.Free))

	v.Alerts = []machineAlert{}
	add := func(level, f string, a ...any) {
		v.Alerts = append(v.Alerts, machineAlert{level, fmt.Sprintf(f, a...)})
	}
	gauge := func(name string, p float64) {
		if p >= badPct {
			add("bad", "%s at %.0f%%", name, p)
		} else if p >= warnPct {
			add("warn", "%s at %.0f%%", name, p)
		}
	}
	if !v.OK {
		return v
	}
	for i := range v.Services {
		s := &v.Services[i]
		recent := 0
		for _, t := range m.hist.Restarts[s.ID] {
			if t >= now.Unix()-machineHours*3600 {
				s.Restarts++
			}
			if t >= now.Unix()-3600 {
				recent++
			}
		}
		if s.State == "down" {
			add("bad", "%s is down", s.Name)
		}
		if recent >= 3 {
			add("warn", "%s: %d restarts in an hour", s.Name, recent)
		}
		if p := pct(float64(s.Mem), float64(s.Limit)); p >= warnPct {
			add("warn", "%s at %.0f%% of its memory limit", s.Name, p)
		}
	}
	gauge("Disk", usedPct(v.Disk))
	gauge("Memory", pct(float64(v.Mem.Used), float64(v.Mem.Total)))
	gauge("CPU", avg)
	return v
}

func (b *brain) machineAPI(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.tlTrim()
	attacks := b.tl[:len(b.tl):len(b.tl)] // points never change once added
	b.mu.Unlock()
	j, _ := json.Marshal(b.machine.view(time.Now(), attacks))
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.Write(j)
}
