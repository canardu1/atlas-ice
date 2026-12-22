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

// The lab studies whole scripts: the actions that carry one keep up to 16 KB.
func TestScriptsAreLoggedWhole(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "l.log"))
	if err != nil {
		t.Fatal(err)
	}
	old := L.f
	L.f = f
	defer func() { L.f = old }()
	for _, a := range []string{"payload", "create", "exec"} {
		L.put("docker", "198.51.100.7", a, strings.Repeat("y", 12000))
		L.put("docker", "198.51.100.7", a, "y"+strings.Repeat("è", 10000))
	}
	s := dockerServer(t)
	script := strings.TrimSpace(strings.Repeat("echo ab | cat; ", 333))
	body, _ := json.Marshal(map[string]any{"Image": "alpine", "Cmd": []string{"sh", "-c", script}, "HostConfig": map[string]any{"Binds": []string{"/:/mnt"}}})
	dockCreate(t, s, "", string(body))
	raw, _ := os.ReadFile(f.Name())
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 7 {
		t.Fatalf("%d lines", len(lines))
	}
	var e struct{ Action, Detail string }
	for i, l := range lines[:6] {
		json.Unmarshal([]byte(l), &e)
		if i%2 == 0 && len(e.Detail) != 12000 {
			t.Errorf("%s: %d of 12000 bytes", e.Action, len(e.Detail))
		}
		if i%2 == 1 && (len(e.Detail) != 16383 || strings.Contains(e.Detail, "\ufffd")) {
			t.Errorf("%s: %d bytes, or cut inside a character", e.Action, len(e.Detail))
		}
	}
	json.Unmarshal([]byte(lines[6]), &e)
	if !strings.HasPrefix(e.Detail, "alpine | sh -c ") || !strings.Contains(e.Detail, script) || !strings.HasSuffix(e.Detail, " | mounts /") {
		t.Errorf("create: %d bytes, ends %q", len(e.Detail), e.Detail[max(0, len(e.Detail)-30):])
	}
}
