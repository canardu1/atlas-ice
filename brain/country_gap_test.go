package main

import (
	"strings"
	"testing"
	"time"
)

func netAt(b *brain, start, end, cc string) {
	if b.S.Nets == nil {
		b.S.Nets = map[string]*NetInfo{}
	}
	b.S.Nets[start] = &NetInfo{Start: start, End: end, Org: "Org " + cc, Country: cc, At: time.Now().UTC().Format(time.RFC3339)}
}

// GeoIP says where an address seems to be; the registry says where its
// network is registered. When they differ (an AFRINIC block registered in the
// Seychelles, routed from France) the report shows both.
func TestReportCountryGeoIPVsRegistry(t *testing.T) {
	b := testBrain(t)
	netAt(b, "102.0.0.0", "102.0.0.255", "SC")
	netAt(b, "45.0.0.0", "45.0.0.255", "nl")
	b.geo["102.0.0.1"] = Geo{CC: "FR", Name: "France"}
	b.geo["102.0.0.2"] = Geo{CC: "FR", Name: "France"}
	b.geo["45.0.0.1"] = Geo{CC: "NL", Name: "Netherlands"} // same, case aside
	b.geo["45.0.0.9"] = Geo{CC: "??", Name: "Unknown"}     // GeoIP unknown: not a gap
	for _, ip := range []string{"102.0.0.1", "102.0.0.2", "45.0.0.1", "45.0.0.9"} {
		b.wk.IPs[ip] = true
	}
	m := b.meta(b.wk)
	if len(m.CountryGaps) != 1 || m.CountryGaps[0] != (CountryGap{Geo: "FR", Reg: "SC", IPs: 2}) {
		t.Fatalf("gaps: %+v", m.CountryGaps)
	}
	sec := section(renderReport(b.wk, nil, Seen{}, nil, m), "GeoIP country vs registry country")
	if !strings.Contains(sec, "| `FR` | `SC` | 2 |") {
		t.Fatalf("section:\n%s", sec)
	}
	empty := section(renderReport(newWeek(time.Now()), nil, Seen{}, nil, testMeta), "GeoIP country vs registry country")
	if !strings.Contains(empty, "No differences") {
		t.Fatalf("empty section:\n%s", empty)
	}
}

// The dossier names the registry country next to GeoIP's when they differ.
func TestDossierRegistryCountry(t *testing.T) {
	b := testBrain(t)
	netAt(b, "102.0.0.0", "102.0.0.255", "SC")
	netAt(b, "45.0.0.0", "45.0.0.255", "NL")
	for ip, g := range map[string]Geo{"102.0.0.1": {CC: "FR", Name: "France"}, "45.0.0.1": {CC: "NL", Name: "Netherlands"}} {
		b.geo[ip] = g
		p := b.profile(ip)
		p.CC, p.Country = g.CC, g.Name
	}
	if d := b.dossier("102.0.0.1"); d == nil || d["regcc"] != "SC" {
		t.Fatalf("want regcc SC, got %v", d["regcc"])
	}
	if d := b.dossier("45.0.0.1"); d == nil || d["regcc"] != nil {
		t.Fatalf("same country: no regcc, got %v", d["regcc"])
	}
}
