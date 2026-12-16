package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A recorded ARIN-style RDAP answer: abuse contact as a role entity.
const rdapARIN = `{
	"handle": "NET-185-220-101-0-1", "name": "HOSTWINDS-CGNAT",
	"entities": [{
		"handle": "ABUSE3956-ARIN", "roles": ["abuse"],
		"vcardArray": ["vcard", [
			["version", {}, "text", "4.0"],
			["fn", {}, "text", "Hostwinds Abuse Department"],
			["email", {}, "text", "abuse@hostwinds.example"]
		]]
	}, {
		"handle": "HOSTWI-ARIN", "roles": ["registrant"],
		"vcardArray": ["vcard", [
			["version", {}, "text", "4.0"],
			["fn", {}, "text", "Hostwinds LLC"],
			["email", {}, "text", "info@hostwinds.example"]
		]]
	}]
}`

// A recorded RIPE-style answer: the abuse mailbox sits on a nested entity.
const rdapRIPE = `{
	"handle": "185.220.100.0 - 185.220.103.255", "name": "M247-EU",
	"entities": [{
		"handle": "ORG-MAEN1-RIPE", "roles": ["registrant"],
		"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "M247"]]],
		"entities": [{
			"handle": "NOC-M247", "roles": ["abuse"],
			"vcardArray": ["vcard", [
				["version", {}, "text", "4.0"],
				["email", {}, "text", "abuse@m247.example"]
			]]
		}]
	}]
}`

func TestRDAPAbuseEntity(t *testing.T) {
	contact, net := parseAbuse([]byte(rdapARIN))
	if contact != "abuse@hostwinds.example" {
		t.Fatalf("abuse role entity should win, got %q", contact)
	}
	if net != "HOSTWINDS-CGNAT" {
		t.Fatalf("net name %q", net)
	}
}

func TestRDAPNestedAbuse(t *testing.T) {
	contact, net := parseAbuse([]byte(rdapRIPE))
	if contact != "abuse@m247.example" {
		t.Fatalf("nested abuse entity missed: %q", contact)
	}
	if net != "M247-EU" {
		t.Fatalf("net name %q", net)
	}
}

func TestRDAPNoAbuseFallsBackToAnyEmail(t *testing.T) {
	contact, _ := parseAbuse([]byte(`{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["email",{},"text","noc@isp.example"]]]}]}`))
	if contact != "noc@isp.example" {
		t.Fatalf("any email beats none: %q", contact)
	}
}

func TestRDAPGarbage(t *testing.T) {
	contact, net := parseAbuse([]byte("not json"))
	if contact != "" || net != "" {
		t.Fatal("garbage must not produce a contact")
	}
	contact, _ = parseAbuse([]byte(`{"entities":[]}`))
	if contact != "" {
		t.Fatal("no entities, no contact")
	}
}

// A RIPE-style network answer with range, country and registrant org.
const rdapNet = `{
	"handle": "185.220.100.0 - 185.220.103.255", "name": "M247-EU",
	"startAddress": "185.220.100.0", "endAddress": "185.220.103.255", "country": "RO",
	"entities": [{
		"handle": "ORG-MAEN1-RIPE", "roles": ["registrant"],
		"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "M247 Europe SRL"]]]
	}]
}`

func fakeRDAP(t *testing.T, body string) *int {
	t.Helper()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("ATLAS_RDAP_URL", srv.URL+"/ip/")
	return &n
}

func TestRDAPNetworkFields(t *testing.T) {
	ni := parseNet([]byte(rdapNet))
	if ni.Start != "185.220.100.0" || ni.End != "185.220.103.255" || ni.Country != "RO" || ni.Org != "M247 Europe SRL" || ni.Name != "M247-EU" {
		t.Fatalf("network fields: %+v", ni)
	}
	if ni.Kind != "hosting" {
		t.Fatalf("M247 is a hosting network: %q", ni.Kind)
	}
}

// One lookup per network, cached 7 days, the Abusix DNS zone when RDAP
// names no mailbox.
func TestNetLookupCachesPerNetworkAndFallsBackToAbusix(t *testing.T) {
	hits := fakeRDAP(t, rdapNet)
	orig := abusixLookup
	defer func() { abusixLookup = orig }()
	abusixLookup = func(ip string) string { return "abuse@m247.example" }
	defer func(g time.Duration) { rdapGap = g }(rdapGap)
	rdapGap = 0
	b := testBrain(t)
	ni := b.lookupNet("185.220.101.4")
	if ni == nil || ni.Abuse != "abuse@m247.example" || ni.Source != "abusix" {
		t.Fatalf("lookup: %+v", ni)
	}
	if again := b.lookupNet("185.220.102.77"); again == nil || *hits != 1 {
		t.Fatalf("same network asked RDAP again: %d hits", *hits)
	}
	b.mu.Lock()
	for _, n := range b.S.Nets {
		n.At = time.Now().Add(-8 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	b.mu.Unlock()
	b.lookupNet("185.220.101.4")
	if *hits != 2 {
		t.Fatalf("a week-old entry should be refreshed: %d hits", *hits)
	}
	if b.lookupNet("10.1.2.3") != nil {
		t.Fatal("private addresses are never looked up")
	}
}

func TestProvidersGroupTheWeek(t *testing.T) {
	b := testBrain(t)
	b.S.Nets = map[string]*NetInfo{
		"a": {Start: "185.220.100.0", End: "185.220.103.255", Name: "M247-EU", Org: "M247 Europe SRL", Abuse: "abuse@m247.example", Country: "RO", At: time.Now().UTC().Format(time.RFC3339)},
		"b": {Start: "45.61.0.0", End: "45.61.255.255", Name: "OTHER", Abuse: "abuse@other.example", At: time.Now().UTC().Format(time.RFC3339)},
	}
	rows, missing := b.providers(map[string]bool{"185.220.101.4": true, "185.220.102.9": true, "45.61.0.12": true, "9.9.9.9": true, "203.0.113.9": true})
	if len(rows) != 2 || rows[0].Org != "M247 Europe SRL" || rows[0].IPs != 2 || rows[0].Abuse != "abuse@m247.example" || missing != 1 {
		t.Fatalf("rows %+v missing %d", rows, missing)
	}
	m := testMeta
	m.Providers, m.NoLookup = rows, missing
	sec := section(renderReport(newWeek(time.Now()), nil, Seen{}, nil, m), "Abuse contacts by provider")
	if !strings.Contains(sec, "abuse@m247.example") || !strings.Contains(sec, "| 2 |") {
		t.Fatalf("report section: %q", sec)
	}
}

// The provider report is neutral and factual and names no host of ours.
func TestProviderReportText(t *testing.T) {
	b := testBrain(t)
	b.cfg.NodeName = "secret-node"
	b.mu.Lock()
	b.bestCommand("185.220.101.4", "uname -a", false)
	subj, body := b.providerReport("185.220.101.4")
	b.mu.Unlock()
	for _, want := range []string{"185.220.101.4", "UTC", "uname -a"} {
		if !strings.Contains(body, want) {
			t.Fatalf("body misses %q: %s", want, body)
		}
	}
	if strings.Contains(body, "secret-node") || strings.Contains(subj, "secret-node") || !strings.Contains(subj, "185.220.101.4") {
		t.Fatalf("subject %q / body leaks our host", subj)
	}
}
