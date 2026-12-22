package main

import (
	"net/url"
	"strings"
	"time"
)

// A one-off command (ssh host 'cmd') is logged once, when it is over: no "End"
// line follows. It used to stay among the open sessions until the sweep noticed
// the connection was gone, which counted a minute or more of waiting as time
// stolen, and no command at all. Its real length is the time since its
// connection logged in, or since the command before it on the same connection.

const (
	connMax = 5000          // connections remembered at once
	connOld = 2 * time.Hour // longer than any fake-shell connection may last
)

// connSeen remembers when a connection logged in or finished a command, and says
// how long it was since the time before (0 when unknown). Call with b.mu held.
func (b *brain) connSeen(addr, at string) float64 {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil || addr == "" {
		return 0
	}
	if b.connAt == nil {
		b.connAt = map[string]time.Time{}
	}
	prev, known := b.connAt[addr]
	if !known && len(b.connAt) >= connMax {
		for k, v := range b.connAt {
			if t.Sub(v) > connOld {
				delete(b.connAt, k)
			}
		}
		if len(b.connAt) >= connMax {
			return 0
		}
	}
	b.connAt[addr] = t
	if d := t.Sub(prev); known && d > 0 && d <= connOld {
		return d.Seconds()
	}
	return 0
}

// oneOffDone books a finished one-off command as a session of one command. Call
// with b.mu held.
func (b *brain) oneOffDone(proto, cmd, addr, at string) {
	secs := b.connSeen(addr, at)
	b.wk.session(1, secs, cmd)
	b.S.Seconds += secs
	b.wk.Seconds += secs
	b.wk.trap(proto).Seconds += secs
	b.gameStolen(proto, secs)
	b.send("tick", b.counters())
}

// sampleHosts notes the hosts a command downloads from, each once per command.
// Call with b.mu held.
func (b *brain) sampleHosts(cmd string) {
	hosts := map[string]bool{}
	for _, u := range reURL.FindAllString(cmd, 5) {
		if i := strings.IndexAny(u, "'\"`;|&<>()"); i >= 0 {
			u = u[:i]
		}
		if pu, err := url.Parse(u); err == nil && pu.Hostname() != "" {
			hosts[strings.ToLower(pu.Hostname())] = true
		}
	}
	// without http://: pairs of whole argument and host. A bare name alone is
	// skipped, it is usually the output file (wget -O run.sh)
	dl := downloadHosts(cmd)
	for i := 0; i+1 < len(dl) && len(hosts) < 5; i += 2 {
		if arg, h := dl[i], dl[i+1]; arg != h || reIPv4.MatchString(h) {
			hosts[strings.ToLower(h)] = true
		}
	}
	for h := range hosts {
		b.wk.sample("host", h)
	}
}
