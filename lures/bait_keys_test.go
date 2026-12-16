package main

import (
	"regexp"
	"strings"
	"testing"
)

// No bait file may name the honeypot: a key reading "atlasICEbait" tells the
// thief at once what it found.
func TestBaitKeysDoNotNameTheHoneypot(t *testing.T) {
	for _, k := range []string{"BAIT_AWS_KEY_ID", "BAIT_AWS_SECRET", "BAIT_AI_KEY", "BAIT_ANTHROPIC_KEY", "BAIT_DEEPSEEK_KEY", "BAIT_HF_TOKEN"} {
		t.Setenv(k, "")
	}
	for _, p := range []string{"/.git/config", "/.env", "/.env.local", "/api_keys.txt", "/.aws/credentials", "/.config/ai_keys.txt"} {
		body, ok := baitBody(p, "203.0.113.1", "198.51.100.9")
		if !ok {
			t.Fatalf("%s not served", p)
		}
		if regexp.MustCompile(`(?i)atlas|honeypot|bait`).MatchString(body) {
			t.Fatalf("%s names the honeypot:\n%s", p, body)
		}
	}
	if !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(awsKeyID()) || !strings.HasPrefix(aiKey(), "sk-proj-") || len(aiKey()) < 40 {
		t.Fatalf("key shapes: %q %q", awsKeyID(), aiKey())
	}
}

// With TRACK_DOMAIN set, the client lists carry one address on that domain,
// unique to the visitor, and the hit is logged with its token.
func TestClientListsCarryATrackingAddress(t *testing.T) {
	t.Setenv("TRACK_DOMAIN", "")
	off, _ := baitBody("/customers.csv", "203.0.113.1", "198.51.100.9")
	if strings.Contains(off, "@track.example") {
		t.Fatal("tracking is off by default")
	}
	t.Setenv("TRACK_DOMAIN", "track.example")
	a, _ := baitBody("/customers.csv", "203.0.113.1", "198.51.100.9")
	b, _ := baitBody("/backup.sql", "203.0.113.1", "198.51.100.9")
	c, _ := baitBody("/customers.csv", "203.0.113.1", "192.0.2.77")
	tok := trackToken("198.51.100.9")
	if len(tok) != 8 || !strings.Contains(a, "fatture."+tok+"@track.example") || !strings.Contains(b, "fatture."+tok+"@track.example") || !strings.Contains(b, "https://track.example/portale/"+tok) {
		t.Fatalf("token %q missing:\n%s\n%s", tok, a, b)
	}
	if strings.Contains(c, tok) {
		t.Fatal("two visitors share a token")
	}
}
