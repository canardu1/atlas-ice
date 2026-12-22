package main

// What a visitor created on the fake Docker, so that it finds it again:
// `docker run` creates, attaches, waits and starts, and bots list the
// containers to check. Nothing runs: a few harmless commands (echo, id…) have
// a canned answer, any other prints nothing and "runs" for ten minutes.

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	dockMaxIPs   = 1000
	dockMaxPerIP = 30
	dockMaxExecs = 2000
	dockLife     = 10 * time.Minute
)

// tests shorten them
var (
	dockCreateWait = 2 * time.Second
	dockStartWait  = 25 * time.Second // "starting"... then fine, it is running (it is not)
	dockExecWait   = 4 * time.Second
)

type dockBox struct {
	ID, Name, Image  string
	Argv             []string
	Tty              bool
	Created, Started time.Time
	stopped          bool
	eof              bool // its script ended: it stops as soon as it starts
	canned           map[string]any
}

type dockExec struct {
	Argv []string
	Tty  bool
	Box  string
}

type dockState struct {
	sync.Mutex
	boxes map[string][]*dockBox
	gone  map[string]map[string]bool // canned containers a visitor deleted
	execs map[string]dockExec
}

func newDockState() *dockState {
	return &dockState{boxes: map[string][]*dockBox{}, gone: map[string]map[string]bool{}, execs: map[string]dockExec{}}
}

var dock = newDockState()

func (d *dockState) add(ip string, b *dockBox) {
	d.Lock()
	defer d.Unlock()
	if d.boxes[ip] == nil && len(d.boxes) >= dockMaxIPs {
		d.boxes = map[string][]*dockBox{}
	}
	l := append(d.boxes[ip], b)
	if len(l) > dockMaxPerIP {
		l = slices.Clone(l[len(l)-dockMaxPerIP:])
	}
	d.boxes[ip] = l
}

func dockMatch(id, name, ref string) bool {
	return ref != "" && (name == ref || id == ref || len(ref) >= 4 && strings.HasPrefix(id, ref))
}

// find looks a container up by name or id: the visitor's own, the office's,
// then anybody's, since a botnet may create from one address and start from another.
func (d *dockState) find(ip, ref string) *dockBox {
	d.Lock()
	defer d.Unlock()
	ref = strings.TrimPrefix(ref, "/")
	for _, b := range d.boxes[ip] {
		if dockMatch(b.ID, b.Name, ref) {
			return b
		}
	}
	for _, c := range dockerContainers {
		id, name := c["Id"].(string), strings.TrimPrefix(c["Names"].([]string)[0], "/")
		if !d.gone[ip][id] && dockMatch(id, name, ref) {
			at := time.Now().Add(-6 * 7 * 24 * time.Hour)
			return &dockBox{ID: id, Name: name, Image: c["Image"].(string), Created: at, Started: at, canned: c}
		}
	}
	for _, l := range d.boxes {
		for _, b := range l {
			if dockMatch(b.ID, b.Name, ref) {
				return b
			}
		}
	}
	return nil
}

func (d *dockState) remove(ip string, b *dockBox) {
	d.Lock()
	defer d.Unlock()
	if b.canned != nil {
		if len(d.gone) >= dockMaxIPs {
			d.gone = map[string]map[string]bool{}
		}
		if d.gone[ip] == nil {
			d.gone[ip] = map[string]bool{}
		}
		d.gone[ip][b.ID] = true
		return
	}
	for k, l := range d.boxes {
		d.boxes[k] = slices.DeleteFunc(l, func(x *dockBox) bool { return x == b })
	}
}

func (d *dockState) set(b *dockBox, f func(*dockBox)) {
	d.Lock()
	defer d.Unlock()
	f(b)
}

// state is "created", "running" or "exited".
func (d *dockState) state(b *dockBox) string {
	d.Lock()
	defer d.Unlock()
	life := dockLife
	if _, known := dockAnswer(b.Argv, b.ID); known {
		life = 0
	}
	switch {
	case b.canned != nil:
		return "running"
	case b.Started.IsZero():
		return "created"
	case b.stopped || time.Since(b.Started) >= life:
		return "exited"
	}
	return "running"
}

func (d *dockState) list(ip string, all bool) []map[string]any {
	d.Lock()
	own := slices.Clone(d.boxes[ip])
	gone := d.gone[ip]
	out := []map[string]any{}
	for _, c := range dockerContainers {
		if !gone[c["Id"].(string)] {
			c = cloneMap(c)
			c["Created"] = time.Now().Add(-6 * 7 * 24 * time.Hour).Unix()
			out = append(out, c)
		}
	}
	d.Unlock()
	for _, b := range own {
		st := d.state(b)
		if st != "running" && !all {
			continue
		}
		status := map[string]string{"created": "Created", "exited": "Exited (0) Less than a second ago", "running": "Up Less than a second"}[st]
		if up := time.Since(b.Started); st == "running" && up > time.Minute {
			status = "Up " + strings.Split(up.Truncate(time.Minute).String(), "m")[0] + " minutes"
		}
		out = append([]map[string]any{{"Id": b.ID, "Names": []string{"/" + b.Name}, "Image": b.Image, "Command": strings.Join(b.Argv, " "),
			"Created": b.Created.Unix(), "Ports": []any{}, "Labels": map[string]string{}, "State": st, "Status": status}}, out...)
	}
	return out
}

func cloneMap(m map[string]any) map[string]any {
	c := make(map[string]any, len(m)+1)
	for k, v := range m {
		c[k] = v
	}
	return c
}

func (d *dockState) inspect(b *dockBox) map[string]any {
	st := d.state(b)
	started := "0001-01-01T00:00:00Z"
	if !b.Started.IsZero() {
		started = b.Started.UTC().Format(time.RFC3339Nano)
	}
	pid := 0
	if st == "running" {
		pid = 20000 + int(b.ID[0])*37
	}
	return map[string]any{"Id": b.ID, "Created": b.Created.UTC().Format(time.RFC3339Nano), "Name": "/" + b.Name, "Driver": "overlay2", "Platform": "linux",
		"State":      map[string]any{"Status": st, "Running": st == "running", "Paused": false, "Restarting": false, "OOMKilled": false, "Dead": false, "Pid": pid, "ExitCode": 0, "Error": "", "StartedAt": started},
		"Config":     map[string]any{"Hostname": b.ID[:min(12, len(b.ID))], "Image": b.Image, "Cmd": b.Argv, "Tty": b.Tty},
		"HostConfig": map[string]any{"NetworkMode": "default"}, "Mounts": []any{}}
}

func (d *dockState) addExec(id string, e dockExec) {
	d.Lock()
	defer d.Unlock()
	if len(d.execs) >= dockMaxExecs {
		d.execs = map[string]dockExec{}
	}
	d.execs[id] = e
}

func (d *dockState) exec(id string) (dockExec, bool) {
	d.Lock()
	defer d.Unlock()
	e, ok := d.execs[id]
	return e, ok
}

// done waits for a container to end; false when the client left first.
func (d *dockState) done(r *http.Request, b *dockBox) bool {
	for end := time.Now().Add(dockLife + time.Minute); time.Now().Before(end); {
		if d.state(b) == "exited" {
			return true
		}
		select {
		case <-r.Context().Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return true
}

func words1(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, s := range x {
			if t, ok := s.(string); ok {
				out = append(out, t)
			}
		}
		return out
	}
	return nil
}

// dockAnswer is what a harmless command prints in a container; false is a
// command that is not run, and is only logged.
func dockAnswer(argv []string, id string) (string, bool) {
	if len(argv) > 2 && (strings.HasSuffix(argv[0], "sh")) && argv[1] == "-c" {
		if strings.ContainsAny(argv[2], ";|&<>$`\\\"'(){}*") {
			return "", false
		}
		argv = strings.Fields(argv[2])
	}
	if len(argv) == 0 {
		return "", false
	}
	host := id[:min(12, len(id))]
	switch line := strings.Join(argv, " "); {
	case argv[0] == "echo":
		return strings.Join(argv[1:], " ") + "\n", true
	case line == "id":
		return "uid=0(root) gid=0(root) groups=0(root)\n", true
	case line == "whoami":
		return "root\n", true
	case line == "hostname":
		return host + "\n", true
	case line == "pwd":
		return "/\n", true
	case line == "true":
		return "", true
	case line == "uname -m":
		return "x86_64\n", true
	case line == "uname -r":
		return MachineKernel + "\n", true
	case line == "uname -a":
		return "Linux " + host + " " + MachineKernel + " #101-Ubuntu SMP Tue Nov 14 13:30:43 UTC 2023 x86_64 GNU/Linux\n", true
	}
	return "", false
}

// dockFrame wraps output the way Docker multiplexes stdout and stderr when
// the container has no terminal.
func dockFrame(s string, tty bool) string {
	if s == "" || tty {
		return s
	}
	h := make([]byte, 8)
	h[0] = 1
	binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
	return string(h) + s
}

func dockStreamType(tty bool) string {
	if tty {
		return "application/vnd.docker.raw-stream"
	}
	return "application/vnd.docker.multiplexed-stream"
}

// dockHijack takes the connection over for attach and exec. A client that asks
// to upgrade must get 101: with 200 `docker run` stops before start.
func dockHijack(w http.ResponseWriter, r *http.Request, tty bool) (io.ReadWriteCloser, bool) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, false
	}
	c, rw, err := hj.Hijack()
	if err != nil {
		return nil, false
	}
	c.SetDeadline(time.Now().Add(dockLife + 2*time.Minute))
	head := "HTTP/1.1 200 OK\r\nContent-Type: " + dockStreamType(tty) + "\r\n\r\n"
	if strings.EqualFold(r.Header.Get("Upgrade"), "tcp") {
		head = "HTTP/1.1 101 UPGRADED\r\nContent-Type: " + dockStreamType(tty) + "\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
	}
	if _, err := io.WriteString(c, head); err != nil {
		c.Close()
		return nil, false
	}
	return struct {
		io.Reader
		io.Writer
		io.Closer
	}{rw, c, c}, true
}

// dockStdin logs what is piped into a container, and closes left when the client goes.
func dockStdin(ip string, c io.Reader, left chan<- struct{}) {
	defer close(left)
	buf := make([]byte, 4096)
	for logged := 0; ; {
		n, err := c.Read(buf)
		if s := strings.TrimSpace(string(buf[:n])); s != "" && logged < 20 {
			logged++
			L.put("docker", ip, "exec", "stdin: "+cut(s, 4000))
		}
		if err != nil {
			return
		}
	}
}

func dockAttach(w http.ResponseWriter, r *http.Request, ip string, b *dockBox) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	c, ok := dockHijack(w, r, b.Tty)
	if !ok {
		return
	}
	defer c.Close()
	left := make(chan struct{})
	go dockStdin(ip, c, left)
	wrote := false
	for end := time.Now().Add(dockLife + time.Minute); time.Now().Before(end); {
		st := dock.state(b)
		if st != "created" && !wrote {
			wrote = true
			out, _ := dockAnswer(b.Argv, b.ID)
			if _, err := io.WriteString(c, dockFrame(out, b.Tty)); err != nil {
				return
			}
		}
		if st == "exited" {
			return
		}
		select {
		case <-left: // the end of its input: a shell reading a script from it ends there
			left = nil
			if n := len(b.Argv); n == 1 && strings.HasSuffix(b.Argv[0], "sh") {
				dock.set(b, func(b *dockBox) { b.stopped, b.eof = true, true })
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func dockWait(w http.ResponseWriter, r *http.Request, b *dockBox) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200) // at once: the client starts the container only after these headers
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	if dock.done(r, b) {
		json.NewEncoder(w).Encode(map[string]any{"StatusCode": 0})
	}
}
