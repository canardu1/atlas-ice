package main

// The abuse contact of a network, asked to RDAP once per IP and cached on the
// profile: the dossier can then offer an email report, not only AbuseIPDB.

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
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

// abuseContact fetches (once, then cached on the profile) the abuse email for
// an IP. Runs outside b.mu: it may take seconds on a slow RIR.
func (b *brain) abuseContact(ip string) (contact, netName string) {
	if p := b.findProfile(ip); p != nil {
		if p.AbuseContact != "" || p.RDAPAt != "" && time.Since(mustRFC(p.RDAPAt)) < 24*time.Hour {
			return p.AbuseContact, p.NetName
		}
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsUnspecified() {
		return "", ""
	}
	resp, err := rdapClient.Get(rdapBase() + ip)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return "", ""
	}
	contact, netName = parseAbuse(body)
	contact = cut(strings.TrimSpace(contact), 80)
	netName = cut(strings.TrimSpace(netName), 60)
	b.mu.Lock()
	if p := b.S.Profiles[ip]; p != nil {
		p.AbuseContact, p.NetName, p.RDAPAt = contact, netName, time.Now().UTC().Format(time.RFC3339)
	}
	b.mu.Unlock()
	return contact, netName
}

func mustRFC(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}
