package main

import "testing"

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
