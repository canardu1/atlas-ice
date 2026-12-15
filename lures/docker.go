package main

// docker: an open Docker Engine API (the classic port 2375 with no TLS), the favourite
// target of cryptominer botnets. It lists a few busy containers, accepts every pull and
// every container, and runs none of them: pulls crawl, starts hang, exec answers slowly.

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
	{"Id": "3f1c9e2a7b4d", "Names": []string{"/billing-db"}, "Image": "postgres:15", "State": "running", "Status": "Up 6 weeks"},
	{"Id": "8a2d5c7e1f90", "Names": []string{"/billing-api"}, "Image": "backupoffice/billing-api:2.3", "State": "running", "Status": "Up 6 weeks"},
	{"Id": "c47b1e93d2a6", "Names": []string{"/nginx"}, "Image": "nginx:1.25", "State": "running", "Status": "Up 6 weeks"},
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
			"KernelVersion": MachineKernel, "GoVersion": "go1.20.10"})
	case p == "/info":
		L.put("docker", ip, "probe", "info")
		js(200, map[string]any{"ID": "BKOF:Q7ZT:3MRX", "Name": MachineHostname, "Containers": 3, "ContainersRunning": 3, "Images": 7,
			"NCPU": MachineNCPU, "MemTotal": int64(MachineMemKB) << 10, "OperatingSystem": MachineOS, "ServerVersion": "24.0.7", "Driver": "overlay2",
			"KernelVersion": MachineKernel, "Architecture": "x86_64", "DefaultRuntime": "runc",
			"Runtimes": map[string]any{"runc": map[string]any{"path": "runc"}, "nvidia": map[string]any{"path": "nvidia-container-runtime"}}})
	case p == "/containers/json":
		L.put("docker", ip, "list", "containers")
		js(200, dockerContainers)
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
		L.put("docker", ip, "create", cut(c.Image, 80)+" | "+cut(strings.TrimSpace(flat(c.Entrypoint)+" "+flat(c.Cmd)), 300)+" | "+strings.Join(flags, ", "))
		time.Sleep(2 * time.Second)
		js(201, map[string]any{"Id": newDockerID(), "Warnings": []string{}})
	case strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		L.put("docker", ip, "start", strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start"))
		time.Sleep(25 * time.Second) // "starting"... then fine, it is running (it is not)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		var e struct{ Cmd any }
		json.Unmarshal([]byte(readBody(r)), &e)
		L.put("docker", ip, "exec", cut(flat(e.Cmd), 300))
		js(201, map[string]any{"Id": newDockerID()})
	case strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		h.Set("Content-Type", "application/vnd.docker.raw-stream")
		w.WriteHeader(200)
		drip(w, strings.Repeat(" ", 64), 1, 2*time.Second)
	case strings.HasPrefix(p, "/containers/") && (strings.HasSuffix(p, "/wait") || strings.HasSuffix(p, "/logs") || strings.HasSuffix(p, "/attach")):
		w.WriteHeader(200)
		drip(w, strings.Repeat("\x00", 120), 1, 3*time.Second)
	case strings.HasPrefix(p, "/containers/") && r.Method == http.MethodDelete:
		L.put("docker", ip, "delete", strings.TrimPrefix(p, "/containers/"))
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		js(200, map[string]any{"Id": strings.Split(strings.TrimPrefix(p, "/containers/"), "/")[0], "State": map[string]any{"Status": "running", "Running": true}})
	default:
		js(404, map[string]any{"message": "page not found"})
	}
}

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

func cut(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
