package main

// Who owns an attacker's network and where its abuse desk is: RDAP (bootstrap
// through rdap.org), the Abusix DNS zone as fallback, cached per network for a
// week, looked up in the background and when a dossier opens.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

var rdapClient = &http.Client{Timeout: 6 * time.Second}

// rdapBase answers the RDAP URL for an IP. rdap.org does the IANA bootstrap for
// us; a deployment can point it at a mirror with ATLAS_RDAP_URL.
func rdapBase() string { return env("ATLAS_RDAP_URL", "https://rdap.org/ip/") }

// parseAbuse pulls the abuse-role email and the network name out of an RDAP
// entity document. Returns "" when the record names none.
func parseAbuse(body []byte) (contact, netName string) {
	var doc struct {
		Name     string `json:"name"`
		Handle   string `json:"handle"`
		Entities []struct {
			Roles    []string          `json:"roles"`
			Vcard    json.RawMessage   `json:"vcardArray"`
			Entities []json.RawMessage `json:"entities"`
		} `json:"entities"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return "", ""
	}
	netName = doc.Name
	if netName == "" {
		netName = doc.Handle
	}
	var anyEmail string
	emails := func(vcard json.RawMessage) []string {
		// vcardArray is ["vcard", [[name, params, type, value], ...]]
		var v []any
		if json.Unmarshal(vcard, &v) != nil || len(v) < 2 {
			return nil
		}
		props, _ := v[1].([]any)
		var out []string
		for _, pr := range props {
			row, _ := pr.([]any)
			if len(row) >= 4 {
				if n, _ := row[0].(string); n == "email" {
					if e, _ := row[3].(string); e != "" {
						out = append(out, e)
					}
				}
			}
		}
		return out
	}
	for _, e := range doc.Entities {
		es := emails(e.Vcard)
		abuse := false
		for _, r := range e.Roles {
			if r == "abuse" {
				abuse = true
			}
		}
		if abuse && len(es) > 0 {
			return es[0], netName
		}
		if len(es) > 0 && anyEmail == "" {
			anyEmail = es[0]
		}
		// registrant/admin entities nest the same shape one level down
		for _, raw := range e.Entities {
			var se struct {
				Roles []string        `json:"roles"`
				Vcard json.RawMessage `json:"vcardArray"`
			}
			if json.Unmarshal(raw, &se) != nil {
				continue
			}
			isAbuse := false
			for _, r := range se.Roles {
				if r == "abuse" {
					isAbuse = true
				}
			}
			if isAbuse {
				if es2 := emails(se.Vcard); len(es2) > 0 {
					return es2[0], netName
				}
			}
			if anyEmail == "" {
				if es2 := emails(se.Vcard); len(es2) > 0 {
					anyEmail = es2[0]
				}
			}
		}
	}
	return anyEmail, netName
}

// NetInfo is what RDAP (or the Abusix DNS zone) says about the network an
// attacker comes from, cached per network for rdapTTL.
type NetInfo struct {
	Start   string `json:"start"` // first and last address of the network
	End     string `json:"end"`
	Name    string `json:"name,omitempty"`
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"`
	Abuse   string `json:"abuse,omitempty"`
	Kind    string `json:"kind,omitempty"` // "hosting", "access" (home/mobile ISP) or ""
	Source  string `json:"source,omitempty"`
	At      string `json:"at"`
}

const (
	rdapTTL      = 7 * 24 * time.Hour
	netsMax      = 4000
	rdapQueueMax = 300
)

// rdapGap spaces two RDAP queries, whoever asks (a var for tests).
var rdapGap = 4 * time.Second

var (
	reHosting = regexp.MustCompile(`(?i)host|cloud|server|data ?cent|datacamp|vps|colo|dedicated|hetzner|ovh|digitalocean|amazon|aws|google|microsoft|azure|linode|akamai|vultr|contabo|alibaba|tencent|m247|leaseweb|choopa|frantech|ponynet|scaleway|oracle|ionos|hostinger|serverion|stark|pfcloud`)
	reAccess  = regexp.MustCompile(`(?i)telecom|telekom|broadband|cable|dsl|mobile|cellular|wireless|fib(er|re)|residential|internet service|isp\b|vodafone|orange|comcast|verizon|telefonica|chinanet|unicom|airtel|jio`)
)

func netKind(name, org string) string {
	s := name + " " + org
	switch {
	case reHosting.MatchString(s):
		return "hosting"
	case reAccess.MatchString(s):
		return "access"
	}
	return ""
}

// parseNet reads the network fields of an RDAP ip-network answer.
func parseNet(body []byte) NetInfo {
	var doc struct {
		Start    string `json:"startAddress"`
		End      string `json:"endAddress"`
		Country  string `json:"country"`
		Entities []struct {
			Roles []string        `json:"roles"`
			Vcard json.RawMessage `json:"vcardArray"`
		} `json:"entities"`
	}
	json.Unmarshal(body, &doc)
	abuse, name := parseAbuse(body)
	ni := NetInfo{Start: doc.Start, End: doc.End, Country: cut(doc.Country, 2), Name: cut(name, 60), Abuse: cut(abuse, 80)}
	for _, e := range doc.Entities {
		for _, r := range e.Roles {
			if r == "registrant" && ni.Org == "" {
				ni.Org = cut(vcardFN(e.Vcard), 80)
			}
		}
	}
	ni.Kind = netKind(ni.Name, ni.Org)
	return ni
}

func vcardFN(vcard json.RawMessage) string {
	var v []any
	if json.Unmarshal(vcard, &v) != nil || len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]any)
	for _, pr := range props {
		if row, _ := pr.([]any); len(row) >= 4 {
			if n, _ := row[0].(string); n == "fn" {
				f, _ := row[3].(string)
				return strings.TrimSpace(f)
			}
		}
	}
	return ""
}

// abusixLookup asks the Abusix abuse-contacts DNS zone (a TXT record per
// reversed address). Reassignable for tests.
var abusixLookup = func(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return ""
	}
	o := a.As4()
	name := fmt.Sprintf("%d.%d.%d.%d.abuse-contacts.abusix.zone", o[3], o[2], o[1], o[0])
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	txt, err := net.DefaultResolver.LookupTXT(ctx, name)
	if err != nil || len(txt) == 0 {
		return ""
	}
	return strings.TrimSpace(strings.Split(txt[0], ",")[0])
}

var docNets = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}

func publicAddr(ip string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return netip.Addr{}, false
	}
	a = a.Unmap()
	for _, doc := range docNets {
		if doc.Contains(a) {
			return netip.Addr{}, false // documentation ranges: no registry to ask
		}
	}
	return a, true
}

// netSpan is how many addresses a network has after its first, nil when it is none.
func netSpan(n *NetInfo) *big.Int {
	s, err1 := netip.ParseAddr(n.Start)
	e, err2 := netip.ParseAddr(n.End)
	if err1 != nil || err2 != nil || s.Is4() != e.Is4() || e.Less(s) {
		return nil
	}
	return new(big.Int).Sub(new(big.Int).SetBytes(e.AsSlice()), new(big.Int).SetBytes(s.AsSlice()))
}

// tooWide: nobody owns a network this large. A registry that knows nothing about an
// address answers with the whole Internet, or with all it was ever given; the largest
// networks with one owner are a /8 of IPv4 and a /16 of IPv6.
func tooWide(n *NetInfo) bool {
	span, bits := netSpan(n), uint(24)
	if strings.Contains(n.Start, ":") {
		bits = 112
	}
	return span != nil && span.BitLen() > int(bits)
}

// rdapNobody is the name registries give to that answer. It owns nothing.
const rdapNobody = "IANA-BLOCK"

// cachedNet answers the fresh cached network holding ip, the narrowest when they
// lie inside one another. Caller holds b.mu.
func (b *brain) cachedNet(a netip.Addr) *NetInfo {
	var best *NetInfo
	var span *big.Int
	for _, n := range b.S.Nets {
		if n.holds(a) && time.Since(mustRFC(n.At)) < rdapTTL {
			if x := netSpan(n); x != nil && (best == nil || x.Cmp(span) < 0) {
				best, span = n, x
			}
		}
	}
	return best
}

// holds tells whether a network has this address in it.
func (n *NetInfo) holds(a netip.Addr) bool {
	s, err1 := netip.ParseAddr(n.Start)
	e, err2 := netip.ParseAddr(n.End)
	return err1 == nil && err2 == nil && s.Is4() == a.Is4() && s.Compare(a) <= 0 && a.Compare(e) <= 0
}

// lookupNet answers the network of ip: from the cache, else one RDAP query
// (spaced by rdapGap) with the Abusix zone when RDAP names no mailbox. Runs
// outside b.mu: a slow registry may take seconds. nil for private addresses
// or when nothing answered.
func (b *brain) lookupNet(ip string) *NetInfo {
	a, ok := publicAddr(ip)
	if !ok {
		return nil
	}
	b.mu.Lock()
	if n := b.cachedNet(a); n != nil {
		cp := *n
		b.mu.Unlock()
		return &cp
	}
	wait := time.Until(b.rdapNext)
	b.rdapNext = time.Now().Add(max(wait, 0) + rdapGap)
	b.mu.Unlock()
	if wait > 0 {
		time.Sleep(wait)
	}
	var ni NetInfo
	if resp, err := rdapClient.Get(rdapBase() + a.String()); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		if resp.StatusCode == 200 {
			ni = parseNet(body)
			ni.Source = "rdap"
			if tooWide(&ni) || ni.Start != "" && ni.End != "" && !ni.holds(a) {
				ni = NetInfo{} // not about this address: its name and mailbox neither
			}
		}
	}
	if ni.Abuse == "" {
		if e := abusixLookup(a.String()); e != "" {
			ni.Abuse, ni.Source = cut(e, 80), "abusix"
		}
	}
	if ni.Abuse == "" && ni.Name == "" {
		return nil
	}
	if ni.Start == "" || ni.End == "" { // no range: cache this address alone
		ni.Start, ni.End = a.String(), a.String()
	}
	ni.At = time.Now().UTC().Format(time.RFC3339)
	b.mu.Lock()
	if b.S.Nets == nil {
		b.S.Nets = map[string]*NetInfo{}
	}
	b.S.Nets[ni.Start+"-"+ni.End] = &ni
	if len(b.S.Nets) > netsMax {
		oldest, ot := "", time.Now()
		for k, n := range b.S.Nets {
			if t := mustRFC(n.At); t.Before(ot) {
				oldest, ot = k, t
			}
		}
		delete(b.S.Nets, oldest)
	}
	if p := b.S.Profiles[ip]; p != nil {
		p.AbuseContact, p.NetName, p.RDAPAt = ni.Abuse, ni.Name, ni.At
	}
	b.mu.Unlock()
	cp := ni
	return &cp
}

// queueNet asks for ip's network in the background. Caller holds b.mu.
func (b *brain) queueNet(ip string) {
	a, ok := publicAddr(ip)
	if !ok || b.cachedNet(a) != nil || b.rdapQueued[ip] || len(b.rdapQueue) >= rdapQueueMax {
		return
	}
	if b.rdapQueued == nil {
		b.rdapQueued = map[string]bool{}
	}
	b.rdapQueued[ip] = true
	b.rdapQueue = append(b.rdapQueue, ip)
}

// rdapTick looks up one queued address: the weekly report groups attackers by
// provider from what these lookups cached.
func (b *brain) rdapTick() {
	b.mu.Lock()
	for len(b.rdapQueue) == 0 && len(b.rdapLater) > 0 {
		b.queueNet(b.rdapLater[0]) // nothing when a neighbour's lookup covered it
		b.rdapLater = b.rdapLater[1:]
	}
	if len(b.rdapQueue) == 0 {
		b.mu.Unlock()
		return
	}
	ip := b.rdapQueue[0]
	b.rdapQueue = b.rdapQueue[1:]
	delete(b.rdapQueued, ip)
	b.mu.Unlock()
	if ni := b.lookupNet(ip); ni != nil {
		b.mu.Lock()
		b.rehost(ip, ni)
		b.mu.Unlock()
	}
}

// netsRepair drops, at the start, the answers an older version should have refused,
// and what was copied from them. Addresses that lost their owner are asked again.
func (b *brain) netsRepair() {
	for k, n := range b.S.Nets {
		if n == nil || tooWide(n) || n.Name == rdapNobody {
			delete(b.S.Nets, k)
		}
	}
	for _, n := range b.S.URLInfo {
		if n.Host == nil || n.Host.Name != rdapNobody && !n.Host.waiting() {
			continue
		}
		ip := n.Host.IP
		n.Host = &urlHost{IP: ip}
		if a, ok := publicAddr(ip); ok {
			if ni := b.cachedNet(a); ni != nil {
				b.rehost(ip, ni)
			}
			b.queueNet(ip)
		}
	}
	for ip, p := range b.S.Profiles {
		if p.NetName == rdapNobody {
			p.NetName, p.AbuseContact, p.RDAPAt = "", "", ""
			b.queueNet(ip)
		}
	}
	for ip := range b.wk.IPs {
		if a, ok := publicAddr(ip); ok && b.cachedNet(a) == nil {
			b.rdapLater = append(b.rdapLater, ip)
		}
	}
}

// waiting: its wrong owner was taken off, and the right one is not known yet.
func (h *urlHost) waiting() bool { return h.Name == "" && h.Abuse == "" && h.At == "" }

// rehost fills in the owner where one is waited for. Caller holds b.mu.
func (b *brain) rehost(ip string, ni *NetInfo) {
	for _, n := range b.S.URLInfo {
		if n.Host != nil && n.Host.IP == ip && n.Host.waiting() {
			n.Host = &urlHost{IP: ip, Name: ni.Name, Abuse: ni.Abuse, At: time.Now().UTC().Format(time.RFC3339)}
		}
	}
}

// ProviderRow is one provider of the weekly report: one email for all its IPs.
type ProviderRow struct {
	Org, Abuse, Country, Kind string
	IPs                       int
}

// providers groups ips by the cached network owner, most IPs first; missing
// counts the addresses no lookup covered yet. Caller holds b.mu.
func (b *brain) providers(ips map[string]bool) ([]ProviderRow, int) {
	by := map[string]*ProviderRow{}
	missing := 0
	for ip := range ips {
		a, ok := publicAddr(ip)
		if !ok {
			continue
		}
		n := b.cachedNet(a)
		if n == nil {
			missing++
			continue
		}
		org := n.Org
		if org == "" {
			org = n.Name
		}
		k := org + "|" + n.Abuse
		r := by[k]
		if r == nil {
			r = &ProviderRow{Org: org, Abuse: n.Abuse, Country: n.Country, Kind: n.Kind}
			by[k] = r
		}
		r.IPs++
	}
	rows := make([]ProviderRow, 0, len(by))
	for _, r := range by {
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].IPs != rows[j].IPs {
			return rows[i].IPs > rows[j].IPs
		}
		return rows[i].Org < rows[j].Org
	})
	return rows, missing
}

// providerReport is the email to the network's abuse desk: neutral, factual,
// UTC times, what the address did and a short excerpt; nothing about our host.
// Caller holds b.mu.
func (b *brain) providerReport(ip string) (subject, body string) {
	p := b.findProfile(ip)
	subject = "Abuse report: attacks from " + ip
	var w strings.Builder
	fmt.Fprintf(&w, "Hello,\n\nthe address %s, which belongs to your network, attacked a server we run.\n\n", ip)
	if p != nil {
		fmt.Fprintf(&w, "First seen: %s UTC\nLast seen:  %s UTC\n", strings.TrimSuffix(strings.Replace(p.First, "T", " ", 1), "Z"), strings.TrimSuffix(strings.Replace(p.Last, "T", " ", 1), "Z"))
		var did []string
		if len(p.Passwords) > 0 || p.Logins > 0 {
			did = append(did, "tried passwords on SSH/Telnet logins")
		}
		if p.Cmds > 0 {
			did = append(did, fmt.Sprintf("ran %d commands in a shell", p.Cmds))
		}
		if len(p.URLs) > 0 {
			did = append(did, "tried to download malware")
		}
		if len(p.Keys) > 0 {
			did = append(did, "planted an SSH key for persistent access")
		}
		if len(did) > 0 {
			fmt.Fprintf(&w, "What it did: %s.\n", strings.Join(did, ", "))
		}
		if len(p.Sample) > 0 {
			w.WriteString("\nExcerpt of what it typed (UTC times above):\n")
			for _, c := range p.Sample {
				w.WriteString("  " + c + "\n")
			}
		}
		if len(p.URLs) > 0 {
			w.WriteString("\nMalware URLs it tried to fetch:\n")
			for i, u := range p.URLs {
				if i == 5 {
					break
				}
				w.WriteString("  " + strings.NewReplacer("http", "hxxp").Replace(u) + "\n")
			}
		}
	}
	w.WriteString("\nPlease look into it. We can share more logs if needed.\n")
	return subject, w.String()
}

func mustRFC(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// countryGaps groups the addresses whose GeoIP country differs from the
// country their network is registered in. Unknown on either side is no gap.
// Caller holds b.mu.
func (b *brain) countryGaps(ips map[string]bool) []CountryGap {
	by := map[[2]string]int{}
	for ip := range ips {
		g := strings.ToUpper(b.geo[ip].CC)
		if len(g) != 2 || g == "??" {
			continue
		}
		a, ok := publicAddr(ip)
		if !ok {
			continue
		}
		n := b.cachedNet(a)
		if n == nil {
			continue
		}
		if r := strings.ToUpper(strings.TrimSpace(n.Country)); len(r) == 2 && r != g {
			by[[2]string{g, r}]++
		}
	}
	out := make([]CountryGap, 0, len(by))
	for k, n := range by {
		out = append(out, CountryGap{Geo: k[0], Reg: k[1], IPs: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IPs != out[j].IPs {
			return out[i].IPs > out[j].IPs
		}
		return out[i].Geo+out[i].Reg < out[j].Geo+out[j].Reg
	})
	return out
}

// banLookupWait is the longest a ban waits for its turn in the RDAP queue to learn
// whether the address is a research scanner; past it the ban goes ahead on the
// cache alone. Zero turns the lookup off (tests: no network).
var banLookupWait = 10 * time.Second

// netForBan answers the network of ip for the research-scanner check: from the
// cache, else one RDAP lookup if the queue is short. Runs outside b.mu.
func (b *brain) netForBan(ip string) *NetInfo {
	a, ok := publicAddr(ip)
	if !ok {
		return nil
	}
	b.mu.Lock()
	if n := b.cachedNet(a); n != nil {
		cp := *n
		b.mu.Unlock()
		return &cp
	}
	busy := banLookupWait <= 0 || time.Until(b.rdapNext) > banLookupWait
	b.mu.Unlock()
	if busy {
		return nil
	}
	return b.lookupNet(ip)
}

// researchDomains are the abuse-mailbox domains of research scanners: projects
// that scan the whole internet and publish or sell what they find to network
// owners. Banning or reporting them helps nobody.
var researchDomains = []string{"shadowserver.org", "censys.com", "censys.io", "modat.io", "onyphe.io",
	"internet-census.org", "abuseradar.com", "netutils.io", "infrawat.ch", "driftnet.io"}

var researchNames = map[string]string{"shadowserver.org": "Shadowserver", "shadowserver": "Shadowserver", "censys.com": "Censys",
	"censys.io": "Censys", "censys": "Censys", "modat.io": "Modat", "onyphe.io": "ONYPHE", "internet-census.org": "Internet Census",
	"infrawat.ch": "Infrawatch", "driftnet.io": "Driftnet"}

// researchNet answers the research scanner that owns n, or "".
func researchNet(n *NetInfo) string {
	if n == nil {
		return ""
	}
	_, dom, _ := strings.Cut(strings.ToLower(strings.TrimSpace(n.Abuse)), "@")
	for _, d := range researchDomains {
		if dom == d || strings.HasSuffix(dom, "."+d) {
			return d
		}
	}
	org := strings.ToLower(n.Org)
	for _, o := range []string{"shadowserver", "censys"} {
		if strings.Contains(org, o) {
			return o
		}
	}
	return ""
}
