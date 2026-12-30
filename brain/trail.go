package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"time"
)

// When an address was with the traps, as the event log tells it. The bestiary keeps only
// the most recent cards, a day or so on a busy server: too few to say of somebody who came
// to a real service last week that no trap ever saw it.

// trail is the time an address spent with the traps (unix, 0 for never).
type trail struct {
	First, Last int64
	Shell       int64 // when it first got into the fake shell
}

func (t *trail) at(sec int64) {
	if t.First == 0 || sec < t.First {
		t.First = sec
	}
	t.Last = max(t.Last, sec)
}

func (t *trail) shell(sec int64) {
	if t.Shell == 0 || sec < t.Shell {
		t.Shell = sec
	}
}

// trapEvent tells what somebody did in a trap from our own actions (bans, reports) and
// from what happened elsewhere (a canary key used, a ban of CrowdSec on a real service).
func trapEvent(ev Event) bool {
	switch ev.Kind {
	case "report", "unban", "error", "canary":
		return false
	}
	return ev.Stage == 1 || ev.Stage == 2
}

// note adds an event to the trails. Caller holds h.mu.
func (h *history) note(ev Event) {
	if !trapEvent(ev) {
		return
	}
	t, err := time.Parse(time.RFC3339, ev.T)
	if err != nil {
		return
	}
	x := h.trails[ev.IP]
	if x == nil {
		x = &trail{}
		h.trails[ev.IP] = x
	}
	x.at(t.Unix())
	if shellEntry(ev.Msg) {
		x.shell(t.Unix())
	}
}

// trailOf answers the trail of each of these addresses. The first call reads the whole
// log; from then on every new event is added as it comes. Never call it with b.mu held.
func (h *history) trailOf(ips []string) map[string]trail {
	h.once.Do(func() {
		h.mu.Lock()
		h.trails = map[string]*trail{} // from here on add notes the new ones
		h.mu.Unlock()
		for _, d := range h.days() {
			lines := readLines(filepath.Join(h.dir, d+".jsonl"))
			h.mu.Lock()
			for _, l := range lines {
				var ev Event
				if json.Unmarshal(l, &ev) == nil {
					h.note(ev)
				}
			}
			h.mu.Unlock()
		}
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]trail{}
	for _, ip := range ips {
		if t := h.trails[ip]; t != nil {
			out[ip] = *t
		}
	}
	return out
}

// eventsOf answers the last events of one address, newest first.
func (h *history) eventsOf(ip string, limit int) []Event {
	var out []Event
	mark := []byte(`"ip":"` + ip + `"`)
	for _, d := range h.days() {
		lines := readLines(filepath.Join(h.dir, d+".jsonl"))
		for i := len(lines) - 1; i >= 0; i-- {
			var ev Event
			if !bytes.Contains(lines[i], mark) || json.Unmarshal(lines[i], &ev) != nil || ev.IP != ip {
				continue
			}
			if out = append(out, ev); len(out) == limit {
				return out
			}
		}
	}
	return out
}

// since is the oldest day of the log, "" when there is none.
func (h *history) since() string {
	if d := h.days(); len(d) > 0 {
		return d[len(d)-1]
	}
	return ""
}

// fullTrail adds to what the log says the card and the logins of the fake shell, which can
// be older. Call with b.mu held.
func (b *brain) fullTrail(ip string, t trail) trail {
	if p := b.S.Profiles[ip]; p != nil {
		for _, s := range []string{p.First, p.Last} {
			if at, err := time.Parse(time.RFC3339, s); err == nil {
				t.at(at.Unix())
			}
		}
	}
	for _, x := range b.let {
		if x.IP == ip {
			t.at(x.At)
			t.shell(x.At)
		}
	}
	return t
}

// order says where somebody who came to a real service between first and last had been
// before: "shell" in the fake shell, "back" in the fake shell too, but between two visits
// to the real service, "trap" in another trap, "real" nowhere (the traps
// came later), "" when no trap ever saw it.
func (t trail) order(first, last int64) string {
	switch {
	case t.First == 0:
		return ""
	case t.Shell > 0 && t.Shell <= last:
		if t.Shell > first {
			return "back"
		}
		return "shell"
	case t.First <= first:
		return "trap"
	}
	return "real"
}
