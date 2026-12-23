package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeHost is a small /proc, /sys and /etc on disk.
type fakeHost struct {
	t    *testing.T
	root string
}

func (h fakeHost) put(path, s string) {
	h.t.Helper()
	p := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h fakeHost) service(id string, pid, startTicks int, cpuUsec, mem, cache, limit uint64) {
	h.put("/sys/fs/cgroup/cgroup.controllers", "cpu memory\n")
	d := "/sys/fs/cgroup/system.slice/atlas-ice-" + id + ".service/"
	h.put(d+"cgroup.procs", fmt.Sprintf("%d\n", pid))
	h.put(d+"cpu.stat", fmt.Sprintf("usage_usec %d\nuser_usec 1\n", cpuUsec))
	h.put(d+"memory.current", fmt.Sprintf("%d\n", mem))
	h.put(d+"memory.stat", fmt.Sprintf("anon 5\ninactive_file %d\n", cache))
	h.put(d+"memory.max", fmt.Sprintf("%d\n", limit))
	// a command name may hold spaces and brackets
	h.put(fmt.Sprintf("/proc/%d/stat", pid), fmt.Sprintf("%d (a b) c) S 1 1 1 0 -1 4194560 5 0 0 0 1 1 0 0 20 0 9 0 %d 100 200\n", pid, startTicks))
	h.enable(id)
}

func (h fakeHost) enable(id string) {
	h.put("/etc/systemd/system/multi-user.target.wants/atlas-ice-"+id+".service", "")
}

const mtBoot = 1_700_000_000

// cpu: jiffies busy and idle of each of two cores
func (h fakeHost) stat(busy0, idle0, busy1, idle1 int) {
	h.put("/proc/stat", fmt.Sprintf("cpu  %d 0 0 %d 0 0 0 0 0 0\ncpu0 %d 0 0 %d 0 0 0 0 0 0\ncpu1 %d 0 0 %d 0 0 0 0 0 0\nintr 1\nbtime %d\n",
		busy0+busy1, idle0+idle1, busy0, idle0, busy1, idle1, mtBoot))
}

func (h fakeHost) net(rx, tx int) {
	h.put("/proc/net/dev", fmt.Sprintf("Inter-|   Receive |  Transmit\n face |bytes packets\n    lo: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0\n  eth0:%d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\ndocker0: 5000 1 0 0 0 0 0 0 5000 1 0 0 0 0 0 0\n", rx, tx))
}

func newFakeHost(t *testing.T) (fakeHost, *machine) {
	h := fakeHost{t, t.TempDir()}
	h.stat(100, 100, 100, 100)
	h.net(1000, 2000)
	h.put("/proc/net/route", "Iface\tDestination\tGateway\neth0\t00000000\t0109EDD4\ndocker0\t000011AC\t00000000\n")
	h.put("/proc/meminfo", "MemTotal: 1000 kB\nMemFree: 300 kB\nMemAvailable: 800 kB\nSwapTotal: 100 kB\nSwapFree: 90 kB\n")
	h.put("/proc/loadavg", "0.50 0.25 0.10 1/99 1234\n")
	h.put("/proc/uptime", "5000.12 9000.00\n")
	m := newMachine(h.root, t.TempDir())
	m.disk = func() (uint64, uint64, uint64, bool) { return 1000, 220, 780, true }
	return h, m
}

var mt0 = time.Unix(1_700_100_000, 0)

func near(a, b float64) bool { return a-b < 0.01 && b-a < 0.01 }

func TestMachineReadsRates(t *testing.T) {
	h, m := newFakeHost(t)
	h.service("lures", 42, 1000, 1_000_000, 500, 100, 1000)
	m.tick(mt0)
	h.stat(200, 100, 125, 175) // core 0 fully busy, core 1 at 25%
	h.net(6000, 12000)
	h.service("lures", 42, 1000, 1_500_000, 500, 100, 1000)
	m.tick(mt0.Add(5 * time.Second))
	v := m.view(mt0.Add(5*time.Second), nil)
	if !v.OK || len(v.Cores) != 2 || !near(v.Cores[0], 100) || !near(v.Cores[1], 25) || !near(v.CPU, 62.5) {
		t.Fatalf("cpu: %+v", v)
	}
	// lo and docker0 carry no traffic of the outside world
	if !near(v.Net.RX, 1000) || !near(v.Net.TX, 2000) {
		t.Fatalf("net: %+v", v.Net)
	}
	if v.Mem.Total != 1000<<10 || v.Mem.Used != 200<<10 || v.Mem.Cache != 500<<10 || v.Mem.SwapUsed != 10<<10 {
		t.Fatalf("mem: %+v", v.Mem)
	}
	if v.Uptime != 5000 || v.Load != [3]float64{.5, .25, .1} {
		t.Fatalf("uptime %d load %v", v.Uptime, v.Load)
	}
	var s *serviceView
	for i := range v.Services {
		if v.Services[i].ID == "lures" {
			s = &v.Services[i]
		}
	}
	// 0.5 s of CPU in 5 s; the page cache does not count as memory in use
	if s == nil || s.State != "up" || !near(s.CPU, 10) || s.Mem != 400 || s.Limit != 1000 || s.Up != 100000-10+5 {
		t.Fatalf("lures: %+v", s)
	}
}

func TestMachineCounterThatGoesBack(t *testing.T) {
	h, m := newFakeHost(t)
	m.tick(mt0)
	h.stat(1, 1, 1, 1)
	h.net(1, 1)
	m.tick(mt0.Add(5 * time.Second))
	if v := m.view(mt0, nil); v.CPU != 0 || v.Net.RX != 0 || v.Net.TX != 0 {
		t.Fatalf("a counter reset made up a value: %+v", v)
	}
}

func TestMachineServiceStates(t *testing.T) {
	h, m := newFakeHost(t)
	h.service("brain", 10, 1000, 1, 1, 0, 100)
	h.enable("shell") // enabled, no processes: down
	m.tick(mt0)
	v := m.view(mt0, nil)
	got := map[string]string{}
	for _, s := range v.Services {
		got[s.ID] = s.State
	}
	if got["brain"] != "up" || got["shell"] != "down" || got["galah"] != "off" {
		t.Fatalf("%v", got)
	}
	if len(v.Alerts) != 1 || v.Alerts[0].Level != "bad" || !strings.Contains(v.Alerts[0].Text, "AI shell") {
		t.Fatalf("alerts: %+v", v.Alerts)
	}
}

func TestMachineCountsRestarts(t *testing.T) {
	h, m := newFakeHost(t)
	h.service("lures", 42, 1000, 9, 1, 0, 100)
	m.tick(mt0)
	m.save()
	m2 := newMachine(h.root, m.dir) // the brain itself restarts: the count goes on
	m2.disk = m.disk
	for i := 1; i <= 3; i++ {
		h.service("lures", 42+i, 1000+i*2000, 9, 1, 0, 100)
		m2.tick(mt0.Add(time.Duration(i) * 5 * time.Second))
	}
	at := mt0.Add(15 * time.Second)
	find := func(v machineView) serviceView {
		for _, s := range v.Services {
			if s.ID == "lures" {
				return s
			}
		}
		return serviceView{}
	}
	v := m2.view(at, nil)
	if s := find(v); s.Restarts != 3 {
		t.Fatalf("restarts: %+v", s)
	}
	if len(v.Alerts) != 1 || v.Alerts[0].Level != "warn" || !strings.Contains(v.Alerts[0].Text, "restart") {
		t.Fatalf("alerts: %+v", v.Alerts)
	}
	if s := find(m2.view(at.Add(8*24*time.Hour), nil)); s.Restarts != 0 {
		t.Fatalf("restarts never expire: %+v", s)
	}
}

func TestMachineThresholds(t *testing.T) {
	for _, c := range []struct {
		used  uint64
		level string
	}{{840, ""}, {850, "warn"}, {950, "bad"}} {
		_, m := newFakeHost(t)
		m.disk = func() (uint64, uint64, uint64, bool) { return 1000, c.used, 1000 - c.used, true }
		m.tick(mt0)
		v := m.view(mt0, nil)
		got := ""
		if len(v.Alerts) > 0 {
			got = v.Alerts[0].Level
		}
		if got != c.level || len(v.Alerts) > 1 {
			t.Errorf("disk at %d/1000: %+v, want %q", c.used, v.Alerts, c.level)
		}
	}
}

func TestMachineHoursLineUpWithAttacks(t *testing.T) {
	h, m := newFakeHost(t)
	now := time.Unix(1_700_100_000/3600*3600+1800, 0)
	m.tick(now.Add(-time.Hour))
	h.stat(200, 100, 100, 200)
	m.tick(now.Add(-time.Hour + 5*time.Second))
	h.stat(300, 100, 200, 200)
	m.tick(now)
	at := func(d time.Duration) tlPoint { return tlPoint{float64(now.Add(d).Unix()), 0, 0, 1} }
	v := m.view(now, []tlPoint{at(-8 * 24 * time.Hour), at(-time.Hour), at(-time.Hour), at(-time.Minute)})
	if len(v.Hours) != 168 {
		t.Fatalf("%d hours", len(v.Hours))
	}
	last, prev, old := v.Hours[167], v.Hours[166], v.Hours[0]
	if last.Attacks != 1 || prev.Attacks != 2 || old.Attacks != 0 {
		t.Fatalf("attacks: %d %d %d", last.Attacks, prev.Attacks, old.Attacks)
	}
	if prev.CPU == nil || !near(*prev.CPU, 50) || last.CPU == nil || !near(*last.CPU, 100) || old.CPU != nil {
		t.Fatalf("cpu: %+v %+v %+v", prev, last, old)
	}
}

func TestMachineHistorySurvivesAndExpires(t *testing.T) {
	h, m := newFakeHost(t)
	m.tick(mt0)
	h.stat(200, 100, 200, 100)
	m.tick(mt0.Add(5 * time.Second))
	m.save()
	m2 := newMachine(h.root, m.dir)
	if v := m2.view(mt0.Add(5*time.Second), nil); v.Hours[167].CPU == nil {
		t.Fatal("history lost on restart")
	}
	m2.disk = m.disk
	m2.tick(mt0.Add(9 * 24 * time.Hour))
	m2.save()
	if raw, _ := os.ReadFile(filepath.Join(m.dir, "machine.json")); strings.Count(string(raw), `"t":`) != 1 {
		t.Fatalf("old hours kept: %s", raw)
	}
}

func TestDiskForecast(t *testing.T) {
	line := func(hours int, perHour float64) []machineHour {
		var o []machineHour
		for i := 0; i < hours; i++ {
			o = append(o, machineHour{T: int64(i), N: 1, Disk: 2e10 + float64(i)*perHour})
		}
		return o
	}
	if s, _ := diskForecast(line(47, 1e6), 100e9, 24e9); s != "learning" {
		t.Errorf("47 hours: %s", s)
	}
	if s, d := diskForecast(line(72, 1e8), 100e9, 24e9); s != "filling" || d != 10 {
		t.Errorf("filling: %s %d", s, d)
	}
	for _, slope := range []float64{0, -1e8} {
		if s, _ := diskForecast(line(72, slope), 100e9, 24e9); s != "steady" {
			t.Errorf("slope %g: %s", slope, s)
		}
	}
}

func TestMachineWithoutProc(t *testing.T) {
	m := newMachine(t.TempDir(), t.TempDir())
	m.tick(mt0)
	v := m.view(mt0, nil)
	j, err := json.Marshal(v)
	if err != nil || v.OK || strings.Contains(string(j), `"services":null`) || strings.Contains(string(j), `"alerts":null`) {
		t.Fatalf("%v %s", err, j)
	}
}

// The load of the server tells an attacker how well the attack is going.
func TestMachineIsPrivate(t *testing.T) {
	b, h := routeBrain(t, "tok")
	b.cfg.Public = true
	for _, p := range []string{"/machine", "/machine.html", "/api/machine"} {
		if w := do(h, "GET", p, ""); w.Code != 401 {
			t.Errorf("%s without password: %d", p, w.Code)
		}
		if w := do(h, "GET", p, "Bearer tok"); w.Code != 401 {
			t.Errorf("%s with the report token: %d", p, w.Code)
		}
		if w := do(h, "GET", p, basicPW); w.Code != 200 {
			t.Errorf("%s with password: %d", p, w.Code)
		}
		if w := do(h, "GET", "/public"+p, ""); w.Code != 404 {
			t.Errorf("/public%s: %d", p, w.Code)
		}
	}
}

// On cgroup v1 the processes cannot be seen: silence, not six false alarms.
func TestMachineWithoutCgroups(t *testing.T) {
	h, m := newFakeHost(t)
	h.enable("brain")
	h.enable("shell")
	m.tick(mt0)
	if v := m.view(mt0, nil); len(v.Services) != 0 || len(v.Alerts) != 0 {
		t.Fatalf("%+v %+v", v.Services, v.Alerts)
	}
}
