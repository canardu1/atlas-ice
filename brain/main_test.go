package main

import (
	"os"
	"testing"
)

// No test reaches a real registry: bans decide on the RDAP cache alone.
func TestMain(m *testing.M) {
	banLookupWait = 0
	os.Exit(m.Run())
}
