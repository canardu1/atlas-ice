package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The fake shell's seed script (scripts/fakefs_seed.py) derives the same
// invented AWS keys, so web bait and shell agree. Both tests pin the SHA-256
// of "id|secret" for the host "backup-office", not the key itself: a literal
// key-shaped string would trip secret scanners for nothing.
const awsVectorDigest = "76abe690121d29856cf4e990c6ebc4d17ab01df99d3872d139db891513713bfa"

func TestAWSKeyVector(t *testing.T) {
	id := "AKIA" + baitCharsFor("backup-office", "aws-id", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
	sec := baitCharsFor("backup-office", "aws-secret", alnum+"+/", 40)
	sum := sha256.Sum256([]byte(id + "|" + sec))
	if got := hex.EncodeToString(sum[:]); got != awsVectorDigest {
		t.Fatalf("derivation changed: %s", got)
	}
}
