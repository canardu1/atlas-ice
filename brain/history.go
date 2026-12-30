package main

// The full event log: every feed event is appended to one JSON-lines file per UTC day in
// DATA_DIR/events, kept historyDays days. The private dashboard pages through it
// (GET /api/history); the public page never sees it.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const historyDays = 90

var reHistDay = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

type history struct {
	dir string
	mu  sync.Mutex
	f   *os.File
	day string

	once   sync.Once
	trails map[string]*trail // nil until somebody asks (trail.go)
}

func newHistory(dir string) *history { return &history{dir: dir} }

func (h *history) add(ev Event) {
	day := ev.T
	if len(day) < 10 || !reHistDay.MatchString(day[:10]) {
		return
	}
	day = day[:10]
	j, err := json.Marshal(ev)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.trails != nil {
		h.note(ev)
	}
	if h.f == nil || h.day != day {
		if h.f != nil {
			h.f.Close()
			h.f = nil
		}
		os.MkdirAll(h.dir, 0o750)
		f, err := os.OpenFile(filepath.Join(h.dir, day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return
		}
		h.f, h.day = f, day
	}
	h.f.Write(append(j, '\n'))
}

// days lists the days on file, newest first.
func (h *history) days() []string {
	ents, _ := os.ReadDir(h.dir)
	var out []string
	for _, e := range ents {
		if d, ok := strings.CutSuffix(e.Name(), ".jsonl"); ok && reHistDay.MatchString(d) {
			out = append(out, d)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// prune deletes the days older than historyDays.
func (h *history) prune(now time.Time) {
	cut := now.UTC().AddDate(0, 0, -historyDays).Format("2006-01-02")
	for _, d := range h.days() {
		if d < cut {
			os.Remove(filepath.Join(h.dir, d+".jsonl"))
		}
	}
}

type historyQuery struct {
	Q      string // case-insensitive, in the IP, the message or the country
	Stage  int    // 0 = all
	Kind   string // "" = all; "report", "unban", "error" select our own actions
	Day    string // only this day
	Cursor string // "day:line": go on with the lines before this one
	Limit  int
	Skip   func(ip string) bool // whose events to leave out
}

type historyPage struct {
	Events []Event  `json:"events"`
	Next   string   `json:"next"` // cursor of the next page, "" at the end
	Days   []string `json:"days"`
}

const historyScanMax = 200000 // lines read per request at most

func (q historyQuery) match(ev Event) bool {
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	return (q.Stage == 0 || ev.Stage == q.Stage) && (q.Kind == "" || ev.Kind == q.Kind) &&
		(needle == "" || strings.Contains(strings.ToLower(ev.IP+" "+ev.Msg+" "+ev.Country), needle)) &&
		(q.Skip == nil || !q.Skip(ev.IP))
}

func (h *history) query(q historyQuery) historyPage {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	days := h.days()
	page := historyPage{Events: []Event{}, Days: days}
	curDay, curLine := "", -1
	if q.Cursor != "" {
		d, n, ok := strings.Cut(q.Cursor, ":")
		l, err := strconv.Atoi(n)
		if !ok || err != nil || !reHistDay.MatchString(d) || l < 0 {
			return page
		}
		curDay, curLine = d, l
	}
	scanned := 0
	for _, d := range days {
		if (q.Day != "" && d != q.Day) || (curDay != "" && d > curDay) {
			continue
		}
		lines := readLines(filepath.Join(h.dir, d+".jsonl"))
		start := len(lines)
		if d == curDay && curLine < start {
			start = curLine
		}
		for i := start - 1; i >= 0; i-- {
			if scanned++; scanned > historyScanMax {
				page.Next = d + ":" + strconv.Itoa(i+1)
				return page
			}
			var ev Event
			if json.Unmarshal(lines[i], &ev) != nil {
				continue
			}
			if !q.match(ev) {
				continue
			}
			page.Events = append(page.Events, ev)
			if len(page.Events) == q.Limit {
				if i > 0 || d != days[len(days)-1] {
					page.Next = d + ":" + strconv.Itoa(i)
				}
				return page
			}
		}
	}
	return page
}

func readLines(path string) [][]byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if l := bytes.TrimSpace(sc.Bytes()); len(l) > 0 {
			out = append(out, append([]byte(nil), l...))
		}
	}
	return out
}

func historyParams(r *http.Request) historyQuery {
	v := r.URL.Query()
	stage, _ := strconv.Atoi(v.Get("stage"))
	limit, _ := strconv.Atoi(v.Get("limit"))
	return historyQuery{Q: v.Get("q"), Stage: stage, Kind: cut(v.Get("kind"), 12), Day: v.Get("day"), Cursor: v.Get("cursor"), Limit: limit}
}

func (b *brain) historyAPI(w http.ResponseWriter, r *http.Request) {
	q := historyParams(r)
	q.Skip = b.selfCheck()
	page := b.hist.query(q)
	j, _ := json.Marshal(page)
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.Write(j)
}
