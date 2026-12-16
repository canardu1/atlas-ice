package main

// Bait keys and tracking addresses. Every value is per installation: the
// installer writes random keys to the secrets file, and without them the
// keys are derived from the host name, so no two machines share one and no
// key spells out what it is.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

const (
	alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	alnum = alpha + "0123456789"
)

// baitChars derives n characters from charset for one key family.
func baitChars(family, charset string, n int) string {
	host, _ := os.Hostname()
	return baitCharsFor(host, family, charset, n)
}

// baitCharsFor is baitChars for a given host name. scripts/fakefs_seed.py
// derives the fake shell's copies the same way (see TestAWSKeyVector).
func baitCharsFor(host, family, charset string, n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", host, family, i)))
		for _, c := range sum {
			if b.Len() == n {
				break
			}
			b.WriteByte(charset[int(c)%len(charset)])
		}
	}
	return b.String()
}

func awsKeyID() string {
	return env("BAIT_AWS_KEY_ID", "AKIA"+baitChars("aws-id", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16))
}
func awsSecret() string { return env("BAIT_AWS_SECRET", baitChars("aws-secret", alnum+"+/", 40)) }

// trackToken is the visitor's tracking token, or "" when TRACK_DOMAIN is unset.
func trackToken(ip string) string {
	if env("TRACK_DOMAIN", "") == "" || ip == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte(aiKey()))
	m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil))[:8]
}

// trackRow formats one client row with the visitor's tracking address, or ""
// when tracking is off. A mail to that address later names who took the list.
func trackRow(ip, format string) string {
	tok := trackToken(ip)
	if tok == "" {
		return ""
	}
	return fmt.Sprintf(format, "fatture."+tok+"@"+env("TRACK_DOMAIN", ""))
}

func trackPortal(ip string) string {
	tok := trackToken(ip)
	if tok == "" {
		return ""
	}
	return "-- client 6 uploads invoices at https://" + env("TRACK_DOMAIN", "") + "/portale/" + tok + "\n"
}
