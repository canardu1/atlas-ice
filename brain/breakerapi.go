package main

// What the page and Icebreaker ask. The page needs the password; Icebreaker needs the code,
// then the token it gets for it, which opens nothing else. With no code and no run its
// addresses do not exist.

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	brkBodyMax   = 256 << 10
	brkEventsMax = 50
	brkFeedMax   = 500
)

type brkEvent struct {
	Trap  string `json:"trap"`
	Layer int    `json:"layer"` // 1 answers, 2 convinces, 3 remembers, 4 withstands
	Kind  string `json:"kind"`
	Text  string `json:"text"`
	N     int    `json:"n"` // counts up, for the page
}

// brkRank: the worst answer of a layer is the one that stays.
var brkRank = map[string]int{"ask": 0, "answer": 0, "held": 1, "untested": 2, "sometimes": 3, "betrayed": 4, "silent": 5}

type brkTrap struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Port int    `json:"port"`
}

var brkNames = map[string]string{"es": "Elasticsearch", "eth": "Ethereum node", "redis": "Redis", "telnet": "Fake router (Telnet)",
	"mcp": "MCP server", "ollama": "Free GPU (Ollama)", "vector": "Vector database", "docker": "Docker", "weblogic": "WebLogic",
	"pulsar": "Pulsar", "btc": "Bitcoin node", "smtp": "Mail (SMTP)", "pop3": "Mail (POP3)", "imap": "Mail (IMAP)", "ftp": "FTP", "adb": "Android"}

// brkTraps are the traps that run on this server, on the port the internet sees.
func (b *brain) brkTraps() []brkTrap {
	out := []brkTrap{{"tarpit", "SSH tarpit", b.decoyPort("tarpit")}, {"ssh", "Fake shell", b.cfg.ShellPort}}
	web := false
	for _, l := range strings.Split(strings.ToLower(b.cfg.Lures), ",") {
		switch l = strings.TrimSpace(l); l {
		case "maze", "wp", "bait", "agentbait":
			web = true
		default:
			if n := brkNames[l]; n != "" {
				out = append(out, brkTrap{l, n, b.decoyPort(l)})
			}
		}
	}
	if web {
		out = append(out, brkTrap{"web", "Web decoys", b.cfg.WebPort})
	}
	return slices.DeleteFunc(out, func(t brkTrap) bool { return t.Port < 1 })
}

type brkReport struct {
	At       time.Time       `json:"at"`
	Report   json.RawMessage `json:"report,omitempty"`
	Markdown string          `json:"markdown"`
}

func (b *brain) brkReportFile() string { return filepath.Join(b.cfg.DataDir, "breaker-report.json") }

// brkView is what the page shows. Call with b.mu held.
func (b *brain) brkView(now time.Time) map[string]any {
	r := &b.brk
	v := map[string]any{"now": now.Unix(), "ice": version, "state": "idle", "traps": b.brkTraps(), "maxCommands": brkCmdMax, "markdown": b.brkLast.Markdown}
	switch {
	case r.TokenHash != "":
		v["state"] = "linking"
		if r.Why != "" {
			v["state"], v["wait"] = "ended", max(0, int(r.Tail.Sub(now).Seconds()+.999))
		} else if b.brkReady() {
			v["state"] = "running"
		}
		fam := []string{}
		for ip := range r.IPs {
			fam = append(fam, brkFamily(ip))
		}
		slices.Sort(fam)
		v["why"], v["began"], v["until"], v["over"], v["commands"] = r.Why, r.Began.Unix(), r.Until.Unix(), fam, r.Commands
		v["bans"], v["feed"], v["results"], v["asked"] = append([]brkBan{}, b.brkBans...), append([]brkEvent{}, b.brkFeed...), b.brkResults, b.brkAsked
		if b.brkLast.At.Before(r.Began) {
			v["markdown"] = "" // the report of the run before
		}
	case r.CodeHash != "" && now.Before(r.CodeUntil):
		v["state"], v["codeUntil"] = "waiting", r.CodeUntil.Unix()
	}
	return v
}

func (b *brain) brkTell(evs []brkEvent) {
	traps := b.brkTraps()
	for _, e := range evs {
		rank, ok := brkRank[e.Kind]
		if !ok || e.Layer < 1 || e.Layer > 4 || !slices.ContainsFunc(traps, func(t brkTrap) bool { return t.ID == e.Trap }) {
			continue
		}
		e.Text = plain(e.Text, 300)
		if e.Kind == "ask" {
			b.brkAsked++
		}
		b.brkPush(e)
		if rank > 0 {
			if b.brkResults == nil {
				b.brkResults = map[string]map[int]string{}
			}
			if b.brkResults[e.Trap] == nil {
				b.brkResults[e.Trap] = map[int]string{}
			}
			if rank > brkRank[b.brkResults[e.Trap][e.Layer]] {
				b.brkResults[e.Trap][e.Layer] = e.Kind
			}
		}
	}
}

// brkPush adds one line to what the page shows. Two kinds are ours alone: "link" and "ban".
func (b *brain) brkPush(e brkEvent) {
	b.brkN++
	e.N = b.brkN
	b.brkFeed = append(b.brkFeed, e)
	if n := len(b.brkFeed) - brkFeedMax; n > 0 {
		b.brkFeed = append([]brkEvent(nil), b.brkFeed[n:]...)
	}
}

func brkFamily(ip string) string {
	if strings.Contains(ip, ":") {
		return "IPv6"
	}
	return "IPv4"
}

func (b *brain) breakerRoutes(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc) {
	say := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, code int, s string) { say(w, code, map[string]string{"error": s}) }
	body := func(w http.ResponseWriter, r *http.Request, v any) bool {
		raw, err := io.ReadAll(io.LimitReader(r.Body, brkBodyMax+1))
		if err != nil || len(raw) > brkBodyMax || json.Unmarshal(raw, v) != nil {
			fail(w, http.StatusBadRequest, "too long, or not readable")
			return false
		}
		return true
	}
	post := func(h http.HandlerFunc) http.HandlerFunc { // POST with the X-Atlas header, as in banRoutes
		return auth(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" {
				fail(w, http.StatusMethodNotAllowed, "use POST from the dashboard")
				return
			}
			h(w, r)
		})
	}
	mux.HandleFunc("/api/breaker", auth(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		j, _ := json.Marshal(b.brkView(time.Now())) // while nothing can change it
		b.mu.Unlock()
		say(w, http.StatusOK, json.RawMessage(j))
	}))
	mux.HandleFunc("/api/breaker/code", post(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		c, until := b.brkNewCode(time.Now()), b.brk.CodeUntil.Unix()
		b.mu.Unlock()
		if c == "" {
			fail(w, http.StatusConflict, "a run is still on: stop it, then wait two minutes")
			return
		}
		say(w, http.StatusOK, map[string]any{"code": c, "until": until})
	}))
	mux.HandleFunc("/api/breaker/stop", post(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.brk.CodeHash = ""
		b.brkEnd("stopped", time.Now())
		b.brkSave()
		b.mu.Unlock()
		say(w, http.StatusOK, map[string]any{})
	}))

	mux.HandleFunc("/api/breaker/v1/pair", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		open := b.brk.CodeHash != "" && time.Now().Before(b.brk.CodeUntil)
		b.mu.Unlock()
		var q struct{ Code string }
		if !open || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if !body(w, r, &q) {
			return
		}
		b.mu.Lock()
		token, nonce, ok := b.brkPair(q.Code, time.Now())
		out := map[string]any{"token": token, "nonce": nonce, "ice": version, "shellPort": b.cfg.ShellPort,
			"until": b.brk.Until.Unix(), "maxCommands": brkCmdMax, "traps": b.brkTraps()}
		b.mu.Unlock()
		if !ok {
			http.NotFound(w, r) // the same as with no code at all
			return
		}
		say(w, http.StatusOK, out)
	})
	run := func(method string, h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			now := time.Now()
			b.mu.Lock()
			on := b.brk.TokenHash != "" && now.Before(b.brk.Tail.Add(brkTokenFor))
			ok := on && b.brkToken(t, now)
			b.mu.Unlock()
			switch {
			case !on:
				http.NotFound(w, r)
			case !ok:
				w.Header().Set("WWW-Authenticate", `Bearer realm="ATLAS ICE"`)
				http.Error(w, "Access denied", http.StatusUnauthorized)
			case r.Method != method:
				w.Header().Set("Allow", method)
				http.Error(w, "Use "+method, http.StatusMethodNotAllowed)
			default:
				h(w, r)
			}
		}
	}
	mux.HandleFunc("/api/breaker/v1/link", run("GET", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		out := map[string]any{"words": append([]string{}, b.brk.Words...), "ready": b.brkReady(), "error": b.brk.Why}
		b.mu.Unlock()
		say(w, http.StatusOK, out)
	}))
	mux.HandleFunc("/api/breaker/v1/progress", run("POST", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Events []brkEvent }
		if !body(w, r, &q) {
			return
		}
		if len(q.Events) > brkEventsMax {
			fail(w, http.StatusBadRequest, "too many events at once")
			return
		}
		b.mu.Lock()
		b.brkTell(q.Events)
		out := map[string]any{"stop": !b.brkRunning(time.Now()), "why": b.brk.Why, "bans": append([]brkBan{}, b.brkBans...)}
		b.mu.Unlock()
		say(w, http.StatusOK, out)
	}))
	mux.HandleFunc("/api/breaker/v1/finish", run("POST", func(w http.ResponseWriter, r *http.Request) {
		var q brkReport
		if !body(w, r, &q) {
			return
		}
		b.mu.Lock()
		q.At = time.Now()
		b.brkLast = q
		writeJSON(b.brkReportFile(), q)
		b.brkEnd("done", q.At)
		b.mu.Unlock()
		say(w, http.StatusOK, map[string]any{})
	}))
}
