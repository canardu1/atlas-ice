package main

// The triple shot: an address attackers download from can be reported to three
// services, and each of them protects somebody else. URLhaus is in takedown.go;
// here are Spamhaus and Netcraft. One click, one service, one address: nothing is
// ever sent by itself, and only the service is contacted, never the address.
// Sending pays nothing: the bounty comes when the server goes dark.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const shotsPerDay = 50 // to one service

// urlShot is a report to one of the two services.
type urlShot struct {
	At      string `json:"at"`
	ID      string `json:"id,omitempty"`      // the service's name for it
	Already bool   `json:"already,omitempty"` // it was told before, not by this click
	State   string `json:"state,omitempty"`   // what the service made of it since
	Checked string `json:"checked,omitempty"`
}

// downShot is one of the three as the lab shows it: none (it does not take this kind), off (no key,
// or no email), ready, closed
// (too old, or down), hit, or known (somebody told them first).
type downShot struct {
	ID    string `json:"id"`
	State string `json:"state"`
	At    string `json:"at,omitempty"`
	Note  string `json:"note,omitempty"`
}

var (
	errSpamKey  = errors.New("set the Spamhaus key in the settings first")
	errSpamName = errors.New("Spamhaus takes only servers reached by IP address, and this one has a name")
	errNetMail  = errors.New("set the email for Netcraft in the settings first")
	errShot     = errors.New("this address cannot be reported: too old, already offline, set aside or already sent")
)

// canShoot: a public download that still works as far as anyone knows.
func (n *urlNote) canShoot(u string, now time.Time) bool {
	return shareable(u) && n.Skip == "" && (n.Listed == "online" || n.fresh(now) && (n.Listed != "offline" || n.Used > n.Checked))
}

// ipHost is the server of an address when it is written as an IP, or nothing.
func ipHost(u string) string {
	if pu, err := url.Parse(u); err == nil {
		if a, err := netip.ParseAddr(pu.Hostname()); err == nil {
			return a.Unmap().String()
		}
	}
	return ""
}

func (b *brain) downShots(u string, n *urlNote, now time.Time) []downShot {
	haus := downShot{ID: "urlhaus", State: "closed"}
	switch {
	case n.Sent != "":
		haus.State, haus.At = "hit", n.Sent
	case n.Listed != "":
		haus.State = "known"
	case b.cfg.URLhausKey == "":
		haus.State = "off"
	case n.canSend(u, now) && n.Skip == "":
		haus.State = "ready"
	}
	out := []downShot{haus}
	for _, id := range []string{"spamhaus", "netcraft"} {
		s := downShot{ID: id, State: "closed"}
		switch x := n.Shots[id]; {
		case x != nil:
			s.State, s.At, s.Note = "hit", x.At, x.State
			if x.Already {
				s.State = "known"
			}
		case id == "spamhaus" && ipHost(u) == "":
			s.State = "none"
		case id == "spamhaus" && b.cfg.SpamhausKey == "", id == "netcraft" && b.cfg.NetcraftEmail == "":
			s.State = "off"
		case n.canShoot(u, now):
			s.State = "ready"
		}
		out = append(out, s)
	}
	return out
}

// shotReason is what the two services are told: our words, nothing the attacker
// typed and no name of ours.
func (b *brain) shotReason(u string, n *urlNote) string {
	day := func(s string) string { return cmp.Or(strings.SplitN(s, "T", 2)[0], "an unknown day") }
	who := b.downAttackers(u, n)
	s := "Malware distribution. Attackers who broke into a honeypot used this address to download a file"
	if n.Run {
		s += " and run it at once"
	}
	s += fmt.Sprintf(". Seen from %d source address%s, first on %s, last on %s (UTC).", who, cond(who == 1, "", "es"), day(cmp.Or(n.First, n.Seen)), day(cmp.Or(n.Used, n.Seen)))
	if n.Hidden {
		s += " The address was hidden under encoding in their script."
	}
	if n.Listed != "" {
		s += " URLhaus lists it" + cond(n.Malware != "", " as "+plain(n.Malware, 40), "") + "."
	}
	return s
}

// downShoot reports one address to one service. Called without b.mu.
func (b *brain) downShoot(ctx context.Context, u, to string) error {
	b.mu.Lock()
	n, now := b.S.URLInfo[u], time.Now()
	key, mail, today, count := b.cfg.SpamhausKey, b.cfg.NetcraftEmail, now.UTC().Format("2006-01-02"), 0
	for _, x := range b.S.URLInfo {
		if s := x.Shots[to]; s != nil && strings.HasPrefix(s.At, today) {
			count++
		}
	}
	busy := to + " " + u
	var err error
	reason := ""
	switch {
	case to != "spamhaus" && to != "netcraft":
		err = errLabInput
	case n == nil:
		err = errLabGone
	case to == "spamhaus" && ipHost(u) == "":
		err = errSpamName
	case to == "spamhaus" && key == "":
		err = errSpamKey
	case to == "netcraft" && mail == "":
		err = errNetMail
	case n.Shots[to] != nil || !n.canShoot(u, now) || b.urlhausBusy[busy]:
		err = errShot
	case count >= shotsPerDay:
		err = fmt.Errorf("that is %d today to one service: enough", shotsPerDay)
	default:
		reason = b.shotReason(u, n)
		if b.urlhausBusy == nil {
			b.urlhausBusy = map[string]bool{}
		}
		b.urlhausBusy[busy] = true
	}
	b.mu.Unlock()
	if err != nil {
		return err
	}
	defer func() {
		b.mu.Lock()
		delete(b.urlhausBusy, busy)
		b.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var shot urlShot
	if to == "spamhaus" {
		shot, err = b.shootSpamhaus(ctx, u, reason, key)
	} else {
		shot, err = shootNetcraft(ctx, u, reason, mail)
	}
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	before := n.state(time.Now())
	if n.Shots == nil {
		n.Shots = map[string]*urlShot{}
	}
	shot.At = time.Now().UTC().Format(time.RFC3339)
	n.Shots[to] = &shot
	if shot.Already {
		return nil
	}
	b.bountyLock(u, n)
	b.decided(n, before)
	b.downScore()
	if ip := b.downWho(u); ip != "" {
		b.eventK(3, ip, "sent 1 download URL(s) to "+map[string]string{"spamhaus": "Spamhaus", "netcraft": "Netcraft"}[to], "report")
	}
	return nil
}

// downWho is one attacker who used the address, to hang the event on.
func (b *brain) downWho(u string) string {
	ip := ""
	for x, p := range b.S.Profiles {
		if slices.Contains(p.URLs, u) && (ip == "" || x < ip) {
			ip = x
		}
	}
	return ip
}

// talk makes one request to a service and reads its JSON answer.
func talk(ctx context.Context, name, method, addr, key string, in, out any) (int, []byte, error) {
	var body io.Reader
	if in != nil {
		j, _ := json.Marshal(in)
		body = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(ctx, method, addr, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("accept", "application/json")
	if in != nil {
		req.Header.Set("content-type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := urlhausClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s did not answer", name) // the error itself could quote the request
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 == 2 && out != nil && json.Unmarshal(raw, out) != nil {
		return resp.StatusCode, raw, fmt.Errorf("%s answered something unreadable", name)
	}
	return resp.StatusCode, raw, nil
}

// ---------- Spamhaus ----------

func spamhausURL(p string) string {
	return env("SPAMHAUS_API", "https://submit.spamhaus.org/portal/api/v1/") + p
}

func spamhausSays(code int, raw []byte) error {
	var j struct{ Message string }
	_ = json.Unmarshal(raw, &j)
	if code == 401 || code == 403 {
		return errors.New("Spamhaus did not accept the key: check it in the settings")
	}
	return fmt.Errorf("Spamhaus answered %d %s", code, plain(j.Message, 120))
}

// spamhausThreat asks once a day what Spamhaus calls an attacking IP: the codes are
// theirs and may change. It has no malware type, for an IP or for a URL, and calling
// a malware link spam or phishing would be a false report.
func (b *brain) spamhausThreat(ctx context.Context, key string) (string, error) {
	b.mu.Lock()
	got, at := b.spamThreat, b.spamThreatAt
	b.mu.Unlock()
	if got != "" && time.Since(at) < 24*time.Hour {
		return got, nil
	}
	var list []struct{ Code, Desc, Type string }
	code, raw, err := talk(ctx, "Spamhaus", http.MethodGet, spamhausURL("lookup/threats-types"), key, nil, &list)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", spamhausSays(code, raw)
	}
	for _, t := range list {
		if (t.Type == "ip" || t.Type == "*") && strings.Contains(strings.ToLower(t.Code+" "+t.Desc), "attack") {
			b.mu.Lock()
			b.spamThreat, b.spamThreatAt = t.Code, time.Now()
			b.mu.Unlock()
			return t.Code, nil
		}
	}
	return "", errors.New("Spamhaus lists no attack type for IP addresses: nothing was sent")
}

// shootSpamhaus reports the server, not the link: see spamhausThreat.
func (b *brain) shootSpamhaus(ctx context.Context, u, reason, key string) (urlShot, error) {
	threat, err := b.spamhausThreat(ctx, key)
	if err != nil {
		return urlShot{}, err
	}
	var j struct{ ID string }
	code, raw, err := talk(ctx, "Spamhaus", http.MethodPost, spamhausURL("submissions/add/ip"), key,
		map[string]any{"threat_type": threat, "reason": reason + " Full address: " + u, "source": map[string]string{"object": ipHost(u)}}, &j)
	switch {
	case code == 208:
		return urlShot{Already: true}, nil
	case code == 200: // it took it, whatever came with the answer
		return urlShot{ID: plain(j.ID, 100)}, nil
	case err != nil:
		return urlShot{}, err
	}
	return urlShot{}, spamhausSays(code, raw)
}

// ---------- Netcraft ----------

func netcraftURL(p string) string {
	return env("NETCRAFT_API", "https://report.netcraft.com/api/v3/") + p
}

func netcraftSays(code int, raw []byte) error {
	var j struct {
		Error   string
		Details []struct{ Message string }
	}
	_ = json.Unmarshal(raw, &j)
	say := j.Error
	for _, d := range j.Details {
		say += " " + d.Message
	}
	return fmt.Errorf("Netcraft answered %d %s", code, plain(say, 160))
}

// shootNetcraft: it takes no anonymous reports, the email is required, and a field
// it does not know makes it refuse the whole report.
func shootNetcraft(ctx context.Context, u, reason, mail string) (urlShot, error) {
	in := map[string]any{"email": mail, "reason": reason, "urls": []map[string]string{{"url": u}}}
	var j struct{ UUID string }
	code, raw, err := talk(ctx, "Netcraft", http.MethodPost, netcraftURL("report/urls"), "", in, &j)
	switch {
	case code/100 == 2:
		return urlShot{ID: plain(j.UUID, 100)}, nil
	case err != nil:
		return urlShot{}, err
	}
	return urlShot{}, netcraftSays(code, raw)
}

// ---------- what became of a report ----------

// downFollow asks the services what they made of the reports already sent. It
// sends nothing, and an answer that does not come is simply not there. Called
// without b.mu.
func (b *brain) downFollow(ctx context.Context, u string) {
	b.mu.Lock()
	key, ask := b.cfg.SpamhausKey, map[string]string{}
	if n := b.S.URLInfo[u]; n != nil {
		for to, s := range n.Shots {
			if t, err := time.Parse(time.RFC3339, s.At); s.ID != "" && err == nil && time.Since(t) < 30*24*time.Hour {
				ask[to] = s.ID
			}
		}
	}
	b.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for to, id := range ask {
		state := ""
		switch {
		case to == "netcraft":
			var j struct{ State string }
			if code, _, err := talk(ctx, "Netcraft", http.MethodGet, netcraftURL("submission/"+url.PathEscape(id)), "", nil, &j); err == nil && code == 200 {
				state = plain(j.State, 40)
			}
		case to == "spamhaus" && key != "":
			var list []struct {
				ID     string
				Listed []string
				Last   *string `json:"last_check"`
			}
			if code, _, err := talk(ctx, "Spamhaus", http.MethodGet, spamhausURL("submissions/list?items=1000&page=1"), key, nil, &list); err == nil && code == 200 {
				for _, x := range list {
					switch {
					case x.ID != id:
					case len(x.Listed) > 0:
						state = "listed in " + plain(strings.Join(x.Listed, ", "), 80)
					case x.Last != nil:
						state = "looked at, not listed"
					default:
						state = "processing"
					}
				}
			}
		}
		if state == "" {
			continue
		}
		b.mu.Lock()
		if n := b.S.URLInfo[u]; n != nil && n.Shots[to] != nil {
			n.Shots[to].State, n.Shots[to].Checked = state, time.Now().UTC().Format(time.RFC3339)
		}
		b.mu.Unlock()
	}
}
