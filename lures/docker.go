package main

// docker: an open Docker Engine API (the classic port 2375 with no TLS), the favourite
// target of cryptominer botnets. It lists a few busy containers, accepts every pull and
// every container, and runs none of them: pulls crawl, starts hang, exec answers slowly.
// dockerstate.go remembers what each visitor created.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var reAPIVersion = regexp.MustCompile(`^/v[0-9]+(\.[0-9]+)?`)

var dockerIDs = struct {
	sync.Mutex
	n int
}{}

func newDockerID() string {
	dockerIDs.Lock()
	dockerIDs.n++
	n := dockerIDs.n
	dockerIDs.Unlock()
	return fmt.Sprintf("%016x%016x%016x%016x", uint64(n)*0x9E3779B97F4A7C15, uint64(n)*0xC2B2AE3D27D4EB4F, uint64(n)*0x165667B19E3779F9, uint64(n)*0x27D4EB2F165667C5)
}

// The same three containers `docker ps` shows inside the fake shell, and "6
// weeks" is the uptime the machine profile declares.
var dockerContainers = []map[string]any{
	{"Id": "3f1c9e2a7b4d", "Names": []string{"/billing-db"}, "Image": "postgres:15", "Command": "docker-entrypoint.sh postgres", "Ports": dockPorts("127.0.0.1", 5432, 5432), "State": "running", "Status": "Up 6 weeks"},
	{"Id": "8a2d5c7e1f90", "Names": []string{"/billing-api"}, "Image": "backupoffice/billing-api:2.3", "Command": "./api --serve", "Ports": dockPorts("0.0.0.0", 8080, 8088), "State": "running", "Status": "Up 6 weeks"},
	{"Id": "c47b1e93d2a6", "Names": []string{"/nginx"}, "Image": "nginx:1.25", "Command": "/docker-entrypoint.sh nginx -g 'daemon off;'", "Ports": append(dockPorts("0.0.0.0", 80, 80), dockPorts("0.0.0.0", 443, 443)...), "State": "running", "Status": "Up 6 weeks"},
}

func dockPorts(ip string, private, public int) []map[string]any {
	return []map[string]any{{"IP": ip, "PrivatePort": private, "PublicPort": public, "Type": "tcp"}}
}

func dockerAPI(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	p := reAPIVersion.ReplaceAllString(r.URL.Path, "")
	h := w.Header()
	h.Set("Api-Version", "1.43")
	h.Set("Docker-Experimental", "false")
	h.Set("Ostype", "linux")
	h.Set("Server", "Docker/24.0.7 (linux)")
	js := func(code int, v any) {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	switch {
	case p == "/_ping":
		L.put("docker", ip, "probe", "ping")
		h.Set("Content-Type", "text/plain")
		if r.Method != http.MethodHead {
			w.Write([]byte("OK"))
		}
	case p == "/version":
		L.put("docker", ip, "probe", "version")
		js(200, map[string]any{"Version": "24.0.7", "ApiVersion": "1.43", "MinAPIVersion": "1.12", "Os": "linux", "Arch": "amd64",
			"KernelVersion": MachineKernel, "GoVersion": "go1.20.10", "GitCommit": "311b9ff", "BuildTime": "2023-10-26T09:07:41.000000000+00:00",
			"Platform": map[string]string{"Name": "Docker Engine - Community"},
			"Components": []map[string]any{{"Name": "Engine", "Version": "24.0.7", "Details": map[string]string{"ApiVersion": "1.43", "MinAPIVersion": "1.12",
				"Arch": "amd64", "Os": "linux", "KernelVersion": MachineKernel, "GoVersion": "go1.20.10", "GitCommit": "311b9ff",
				"BuildTime": "Thu Oct 26 09:07:41 2023", "Experimental": "false"}}}})
	case p == "/info":
		L.put("docker", ip, "probe", "info")
		js(200, map[string]any{"ID": "BKOF:Q7ZT:3MRX", "Name": MachineHostname, "Containers": 3, "ContainersRunning": 3, "Images": 7,
			"NCPU": MachineNCPU, "MemTotal": int64(MachineMemKB) << 10, "OperatingSystem": MachineOS, "ServerVersion": "24.0.7", "Driver": "overlay2",
			"KernelVersion": MachineKernel, "Architecture": "x86_64", "DefaultRuntime": "runc",
			"Runtimes": map[string]any{"runc": map[string]any{"path": "runc"}, "nvidia": map[string]any{"path": "nvidia-container-runtime"}}})
	case p == "/containers/json":
		L.put("docker", ip, "list", "containers")
		all := r.URL.Query().Get("all")
		js(200, dock.list(ip, all != "" && all != "0" && all != "false"))
	case p == "/images/json":
		L.put("docker", ip, "list", "images")
		js(200, []map[string]any{{"Id": "sha256:4e1b", "RepoTags": []string{"postgres:15"}}, {"Id": "sha256:9a7c", "RepoTags": []string{"nginx:1.25"}},
			{"Id": "sha256:c2d0", "RepoTags": []string{"backupoffice/billing-api:2.3"}}})
	case p == "/images/create" && r.Method == http.MethodPost:
		img := r.URL.Query().Get("fromImage")
		if t := r.URL.Query().Get("tag"); t != "" && !strings.Contains(img, ":") {
			img += ":" + t
		}
		L.put("docker", ip, "pull", cut(img, 200))
		h.Set("Content-Type", "application/json")
		w.WriteHeader(200)
		var b strings.Builder
		fmt.Fprintf(&b, "{\"status\":\"Pulling from %s\"}\n", jsonEsc(img))
		for i := 1; i <= 40; i++ {
			fmt.Fprintf(&b, "{\"status\":\"Downloading\",\"progressDetail\":{\"current\":%d,\"total\":52428800},\"id\":\"a1f3c\"}\n", i*1310720/10)
		}
		drip(w, b.String(), 96, 3*time.Second) // a pull that takes minutes and never finishes
	case p == "/containers/create" && r.Method == http.MethodPost:
		var c struct {
			Image      string
			Cmd        any
			Entrypoint any
			Tty        bool
			HostConfig struct {
				Privileged  bool
				Binds       []string
				PidMode     string
				NetworkMode string
			}
		}
		json.Unmarshal([]byte(readBody(r)), &c)
		var flags []string
		if c.HostConfig.Privileged {
			flags = append(flags, "privileged")
		}
		for _, b := range c.HostConfig.Binds {
			if strings.HasPrefix(b, "/:") || strings.HasPrefix(b, "/etc") || strings.HasPrefix(b, "/root") || strings.Contains(b, "docker.sock") {
				flags = append(flags, "mounts "+strings.SplitN(b, ":", 2)[0])
			}
		}
		if c.HostConfig.PidMode == "host" {
			flags = append(flags, "host pid")
		}
		L.put("docker", ip, "create", cut(c.Image, 80)+" | "+cut(strings.TrimSpace(flat(c.Entrypoint)+" "+flat(c.Cmd)), scriptMax)+" | "+strings.Join(flags, ", "))
		name := strings.TrimPrefix(r.URL.Query().Get("name"), "/")
		if old := dock.find(ip, name); name != "" && old != nil && old.Name == name {
			js(409, map[string]any{"message": fmt.Sprintf(`Conflict. The container name "/%s" is already in use by container "%s". You have to remove (or rename) that container to be able to reuse that name.`, name, old.ID)})
			return
		}
		id := newDockerID()
		if name == "" {
			name = dockNames[int(id[1])%len(dockNames)] + "_" + dockPeople[int(id[2])%len(dockPeople)]
		}
		time.Sleep(dockCreateWait)
		dock.add(ip, &dockBox{ID: id, Name: cut(name, 64), Image: cut(c.Image, 80), Argv: append(words1(c.Entrypoint), words1(c.Cmd)...), Tty: c.Tty, Created: time.Now()})
		js(201, map[string]any{"Id": id, "Warnings": []string{}})
	case strings.HasPrefix(p, "/containers/"):
		ref, verb, _ := strings.Cut(strings.TrimPrefix(p, "/containers/"), "/")
		// what the visitor tried is logged whether the container exists or not
		var e struct {
			Cmd any
			Tty bool
		}
		switch {
		case verb == "start":
			L.put("docker", ip, "start", ref)
		case verb == "exec":
			json.Unmarshal([]byte(readBody(r)), &e)
			L.put("docker", ip, "exec", cut(flat(e.Cmd), scriptMax))
		case r.Method == http.MethodDelete:
			L.put("docker", ip, "delete", ref)
		}
		b := dock.find(ip, ref)
		if b == nil {
			js(404, map[string]any{"message": "No such container: " + cut(ref, 80)})
			return
		}
		switch {
		case verb == "" && r.Method == http.MethodDelete:
			dock.set(b, func(b *dockBox) { b.stopped = true })
			dock.remove(ip, b)
			w.WriteHeader(http.StatusNoContent)
		case verb == "start":
			time.Sleep(dockStartWait)
			dock.set(b, func(b *dockBox) { b.Started, b.stopped = time.Now(), b.eof })
			w.WriteHeader(http.StatusNoContent)
		case verb == "stop" || verb == "kill":
			dock.set(b, func(b *dockBox) { b.stopped = true })
			w.WriteHeader(http.StatusNoContent)
		case verb == "restart" || verb == "resize" || verb == "rename" || verb == "pause" || verb == "unpause":
			w.WriteHeader(http.StatusNoContent)
		case verb == "exec":
			id := newDockerID()
			dock.addExec(id, dockExec{Argv: words1(e.Cmd), Tty: e.Tty, Box: b.ID})
			js(201, map[string]any{"Id": id})
		case verb == "attach":
			dockAttach(w, r, ip, b)
		case verb == "wait":
			dockWait(w, r, b)
		case verb == "logs":
			out := ""
			if dock.state(b) != "created" {
				out, _ = dockAnswer(b.Argv, b.ID)
			}
			h.Set("Content-Type", dockStreamType(b.Tty))
			w.Write([]byte(dockFrame(out, b.Tty)))
		case verb == "json":
			js(200, dock.inspect(b))
		default:
			js(404, map[string]any{"message": "page not found"})
		}
	case strings.HasPrefix(p, "/exec/"):
		id, verb, _ := strings.Cut(strings.TrimPrefix(p, "/exec/"), "/")
		e, ok := dock.exec(id)
		if !ok {
			js(404, map[string]any{"message": "No such exec instance: " + cut(id, 80)})
			return
		}
		switch verb {
		case "json":
			js(200, map[string]any{"ID": id, "Running": false, "ExitCode": 0, "ContainerID": e.Box, "OpenStdin": false, "OpenStdout": true, "OpenStderr": true})
		case "resize":
			w.WriteHeader(http.StatusOK)
		case "start":
			var q struct{ Detach bool }
			json.Unmarshal([]byte(readBody(r)), &q)
			if q.Detach {
				w.WriteHeader(http.StatusOK)
				return
			}
			c, ok := dockHijack(w, r, e.Tty)
			if !ok {
				return
			}
			defer c.Close()
			go dockStdin(ip, c, make(chan struct{}))
			time.Sleep(dockExecWait)
			out, _ := dockAnswer(e.Argv, e.Box)
			c.Write([]byte(dockFrame(out, e.Tty)))
		default:
			js(404, map[string]any{"message": "page not found"})
		}
	default:
		js(404, map[string]any{"message": "page not found"})
	}
}

// what Docker calls a container without a name
var (
	dockNames  = []string{"brave", "eager", "quiet", "vibrant", "nifty", "amazing", "hopeful", "jolly"}
	dockPeople = []string{"hopper", "curie", "euler", "turing", "noether", "bohr", "lovelace", "kepler"}
)

// flat turns a Docker Cmd (a string or a list of strings) into one line.
func flat(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		parts := make([]string, 0, len(x))
		for _, s := range x {
			parts = append(parts, fmt.Sprint(s))
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func jsonEsc(s string) string {
	b, _ := json.Marshal(s)
	return strings.Trim(string(b), `"`)
}

// scriptMax is how much of a container's command is logged; the image and the
// flags still fit beside it in one log line (logger.put).
const scriptMax = 12000

func cut(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
