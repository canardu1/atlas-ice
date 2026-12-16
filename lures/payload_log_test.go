package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A 4096-bit RSA key is about 730 characters: a Redis payload carrying one
// is logged whole, or the brain could not fingerprint it.
func TestRedisKeyPayloadIsLoggedWhole(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "l.log"))
	if err != nil {
		t.Fatal(err)
	}
	old := L.f
	L.f = f
	defer func() { L.f = old }()
	payload := "\n\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDE/Ff08YSgXHmYDuFSaIEfLdtNoGVp3aZMNPRS3IyWXerteQX1W8a/tdOBI4gIGP7I10eOz4cZWGK0eQ55jDJmNq4/c95zI2YZxbL4UKo1enPOez5TjorCBBuepe9XCMbZW7Otcti7QNIKMdrLrV/Ujhtg+DUPkxPwb6Y6ed3fTmy8NZ3ITJGAtUp/pVPBAkztdAGacNpAWpn16Ef+WSap3fH+AGhzcPFs4k3Qm/12d01fn+bLXJdSxs55XfR1vgNHgZn9gnQrp35r9/L/bSxS3UvCAbGBzSRbZeM0gMTNVk7ZrU5X0GpO2q3XmIxWuQ7fUVsSBPQtp4P7kZOEJCP5AfF8uPFQRN404QNysUhk7AAWGhCiaIWk9O/lZHnwgwXOCf6F64u8tA9Cl3+N1L16H0CL1gh0DxC5GC8NechH5DUbujw+svU4Ui44BNqy0OWBi6hU++z77mMuIId3v17FeDwMHwl5Sa71YUpokSyGo8C4yP9RrMrDTonsFKrA7Sy/EsTc4LqLdtxKEX66h3FMbX/lhv320zMyznnBBhtEKM5LIhUt90qicdVKmK084BKt9y8ZhRmkjCQLH5DHPwqn+uWQrbAM//CbYu8sYq7kCRvV6R8Hfl8NFWuMavpX6/ca0hnS1O2MxtDGHmSTFDVMjZ7qTkfX7eKsgqgHj8Wp7w== big\n\n"
	L.put("redis", "198.51.100.7", "payload", payload)
	L.put("redis", "198.51.100.7", "set", strings.Repeat("x", 5000))
	raw, _ := os.ReadFile(f.Name())
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var e struct{ Detail string }
	json.Unmarshal([]byte(lines[0]), &e)
	if e.Detail != payload {
		t.Fatalf("payload cut to %d of %d bytes", len(e.Detail), len(payload))
	}
	json.Unmarshal([]byte(lines[1]), &e)
	if len(e.Detail) != 600 {
		t.Fatalf("other details stay capped at 600, got %d", len(e.Detail))
	}
}
