// ATLAS//ICE tarpit: an SSH server that never finishes saying hello.
//
// It sends an endless pre-banner, one random line at a time (RFC 4253 lets a server
// send other lines before its "SSH-" version line, and clients wait for it).
// Quicksand: every time the same IP comes back, the lines come slower.
// Log lines follow endlessh's format, so CrowdSec's endlessh parser reads them as is.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var version = "dev"

type visitor struct {
	Visits int       `json:"visits"`
	Last   time.Time `json:"last"`
	open   int
}

type tarpit struct {
	mu         sync.Mutex
	visitors   map[string]*visitor
	clients    int
	maxClients int
	perIP      int
	quicksand  bool
	steps      []time.Duration
	logf       *os.File
	statePath  string
}

func envInt(k string, d int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return n
	}
	return d
}

func main() {
	port := flag.Int("port", envInt("TARPIT_PORT", 2222), "TCP port to listen on")
	logPath := flag.String("log", "/var/log/atlas-ice/tarpit/tarpit.log", "log file")
	state := flag.String("state", "/var/lib/atlas-ice/tarpit/visitors.json", "where returning visitors are remembered")
	defSteps := os.Getenv("TARPIT_STEPS")
	if defSteps == "" {
		defSteps = "10s,30s,60s"
	}
	steps := flag.String("steps", defSteps, "delay between lines on the 1st, 2nd, 3rd+ visit")
	quick := flag.Bool("quicksand", os.Getenv("QUICKSAND") != "false", "slow down returning visitors")
	maxc := flag.Int("max-clients", 4096, "maximum trapped connections")
	perIP := flag.Int("per-ip", 8, "maximum trapped connections from one IP")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	t := &tarpit{visitors: map[string]*visitor{}, maxClients: *maxc, perIP: *perIP, quicksand: *quick, statePath: *state}
	for _, s := range strings.Split(*steps, ",") {
		d, err := time.ParseDuration(strings.TrimSpace(s))
		if err != nil || d <= 0 {
			log.Fatalf("bad -steps value %q", s)
		}
		t.steps = append(t.steps, d)
	}
	f, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		log.Fatalf("log: %v", err)
	}
	t.logf = f
	t.load()

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	log.Printf("ATLAS//ICE tarpit %s on :%d (quicksand %v, steps %v)", version, *port, t.quicksand, t.steps)

	go func() {
		for range time.Tick(5 * time.Minute) {
			t.save()
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-sig; t.save(); os.Exit(0) }()

	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go t.handle(c)
	}
}

func (t *tarpit) logLine(format string, a ...any) {
	line := time.Now().UTC().Format("2006-01-02T15:04:05.000Z") + " " + fmt.Sprintf(format, a...) + "\n"
	t.mu.Lock()
	t.logf.WriteString(line)
	t.mu.Unlock()
}

func (t *tarpit) handle(c net.Conn) {
	addr, _ := c.RemoteAddr().(*net.TCPAddr)
	if addr == nil {
		c.Close()
		return
	}
	ip := addr.IP.String()

	t.mu.Lock()
	v := t.visitors[ip]
	if v == nil || time.Since(v.Last) > 7*24*time.Hour {
		v = &visitor{}
		t.visitors[ip] = v
	}
	if t.clients >= t.maxClients || v.open >= t.perIP {
		t.mu.Unlock()
		c.Close()
		return
	}
	if v.open == 0 {
		v.Visits++
	}
	v.Last = time.Now()
	v.open++
	t.clients++
	n, visit := t.clients, v.Visits
	t.mu.Unlock()

	step := 0
	if t.quicksand {
		step = visit - 1
	}
	if step >= len(t.steps) {
		step = len(t.steps) - 1
	}
	interval := t.steps[step]
	t.logLine("ACCEPT host=%s port=%d n=%d/%d visit=%d interval=%s", ip, addr.Port, n, t.maxClients, visit, interval)

	start, sent := time.Now(), 0
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	buf := make([]byte, 512)
	for {
		// a random line that never starts with "SSH-", so the client keeps waiting
		line := make([]byte, 3+r.Intn(30))
		for i := range line {
			line[i] = byte(32 + r.Intn(95))
		}
		if line[0] == 'S' {
			line[0] = 'X'
		}
		c.SetWriteDeadline(time.Now().Add(30 * time.Second))
		k, err := c.Write(append(line, '\r', '\n'))
		sent += k
		if err != nil {
			break
		}
		// wait the full interval, discarding whatever the client sends,
		// but notice at once if it hangs up
		if !wait(c, buf, interval) {
			break
		}
	}
	c.Close()

	t.mu.Lock()
	v.open--
	v.Last = time.Now()
	t.clients--
	t.mu.Unlock()
	t.logLine("CLOSE host=%s port=%d time=%.3f bytes=%d visit=%d", ip, addr.Port, time.Since(start).Seconds(), sent, visit)
}

// wait returns false when the client is gone.
func wait(c net.Conn, buf []byte, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	for {
		if _, err := c.Read(buf); err != nil {
			ne, ok := err.(net.Error)
			return ok && ne.Timeout()
		}
	}
}

func (t *tarpit) load() {
	data, err := os.ReadFile(t.statePath)
	if err != nil {
		return
	}
	m := map[string]*visitor{}
	if json.Unmarshal(data, &m) == nil {
		t.visitors = m
	}
}

func (t *tarpit) save() {
	t.mu.Lock()
	for ip, v := range t.visitors { // forget visitors not seen for a week
		if v.open == 0 && time.Since(v.Last) > 7*24*time.Hour {
			delete(t.visitors, ip)
		}
	}
	data, _ := json.Marshal(t.visitors)
	t.mu.Unlock()
	tmp := t.statePath + ".tmp"
	if os.WriteFile(tmp, data, 0o640) == nil {
		os.Rename(tmp, t.statePath)
	}
}
