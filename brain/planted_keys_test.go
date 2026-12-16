package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Throwaway public keys made for these tests with ssh-keygen; each want is
// what `ssh-keygen -lf` printed for it.
const (
	testKeyED   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJY7WuDEtyHvU5bQPcScputb8iunEwKcZ408tOznX/DS"
	testKeyRSA  = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC6DoKWklqNV3Gsahm17GsnXNNn14IV6IM6TVjsAl6Qygfkl6dJn3YSyBYiy/o3k+pZreUSmuHIPRTcL59ZrTd2xzcY+Yw4G+T3QecNtEbfNZpnKOcLYLjU4NG5j2/cx1iePCcszeiouBUZo+xUBLUqtsoTHUFy4fC8XtX6GYmb2Ar+ITpysXbyE2kpWbO0qi8YcJhpnPGI+PCP12Y7D9E8Mzd1IELLqeyFjLLJPosdfQbHP4ymZyd5fu4BfpbJt4SdB+jejbM5XE4rinSQWQjXlhv7mt1t7QPKGzED8l6V4lXGFJsqf/Ck9ZlobQF8Cv/uohWuTM8dbSVSC0aa3nfp"
	testKeyRSA4 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDE/Ff08YSgXHmYDuFSaIEfLdtNoGVp3aZMNPRS3IyWXerteQX1W8a/tdOBI4gIGP7I10eOz4cZWGK0eQ55jDJmNq4/c95zI2YZxbL4UKo1enPOez5TjorCBBuepe9XCMbZW7Otcti7QNIKMdrLrV/Ujhtg+DUPkxPwb6Y6ed3fTmy8NZ3ITJGAtUp/pVPBAkztdAGacNpAWpn16Ef+WSap3fH+AGhzcPFs4k3Qm/12d01fn+bLXJdSxs55XfR1vgNHgZn9gnQrp35r9/L/bSxS3UvCAbGBzSRbZeM0gMTNVk7ZrU5X0GpO2q3XmIxWuQ7fUVsSBPQtp4P7kZOEJCP5AfF8uPFQRN404QNysUhk7AAWGhCiaIWk9O/lZHnwgwXOCf6F64u8tA9Cl3+N1L16H0CL1gh0DxC5GC8NechH5DUbujw+svU4Ui44BNqy0OWBi6hU++z77mMuIId3v17FeDwMHwl5Sa71YUpokSyGo8C4yP9RrMrDTonsFKrA7Sy/EsTc4LqLdtxKEX66h3FMbX/lhv320zMyznnBBhtEKM5LIhUt90qicdVKmK084BKt9y8ZhRmkjCQLH5DHPwqn+uWQrbAM//CbYu8sYq7kCRvV6R8Hfl8NFWuMavpX6/ca0hnS1O2MxtDGHmSTFDVMjZ7qTkfX7eKsgqgHj8Wp7w=="
	testFPED    = "SHA256:sYb3rJvgk/j2CKALOgEjIdeiGrQ9N46aWWTe1IxjLnI"
	testFPRSA   = "SHA256:wInvawD/kTEMpYqBK8Uo5O3Sr7IzDEcsV561ZFEEuSg"
	testFPRSA4  = "SHA256:qgEtmHBcoeIXxMHk8GiAd0R4uUEC7IffviUuCckl9FY"
)

// A key late in a long one-liner (RSA keys are far longer than the 200
// characters the other IOCs look at) still gets ssh-keygen's fingerprint.
func TestPlantedKeyFingerprintMatchesSSHKeygen(t *testing.T) {
	for _, c := range []struct{ key, fp string }{{testKeyED, testFPED}, {testKeyRSA, testFPRSA}, {testKeyRSA4, testFPRSA4}} {
		p := &Profile{Tags: map[string]bool{}}
		p.trackCmd(`cd ~ && rm -rf .ssh && mkdir .ssh && echo "` + c.key + ` crew" >> .ssh/authorized_keys && chmod -R go= ~/.ssh && cd ~`)
		algo, _, _ := strings.Cut(c.key, " ")
		if len(p.Keys) != 1 || p.Keys[0] != algo+" "+c.fp {
			t.Fatalf("%s: want %q, got %v", algo, algo+" "+c.fp, p.Keys)
		}
	}
}

// A key cut short (a capped log line) is not a key: no invented fingerprint.
func TestTruncatedKeyIsNotFingerprinted(t *testing.T) {
	p := &Profile{Tags: map[string]bool{}}
	p.trackCmd("echo " + testKeyRSA[:len(testKeyRSA)/2] + " >> .ssh/authorized_keys")
	if len(p.Keys) != 0 {
		t.Fatalf("a truncated key got a fingerprint: %v", p.Keys)
	}
}

func TestPlantedKeysReadTheComment(t *testing.T) {
	ks := plantedKeys("echo '" + testKeyRSA + " mdrfckr'>>.ssh/authorized_keys")
	if len(ks) != 1 || ks[0].FP != testFPRSA || ks[0].Algo != "ssh-rsa" || ks[0].Comment != "mdrfckr" {
		t.Fatalf("got %+v", ks)
	}
	if ks := plantedKeys("echo " + testKeyED + ">>x"); len(ks) != 1 || ks[0].Comment != "" {
		t.Fatalf("no comment: got %+v", ks)
	}
}

func lureLine(ip, trap, action, detail string) string {
	j, _ := json.Marshal(map[string]string{"t": "2026-12-16T10:00:00Z", "trap": trap, "ip": ip, "action": action, "detail": detail})
	return string(j)
}

// The Redis authorized_keys trick (SET x "\n\nssh-rsa …\n\n", then CONFIG SET
// dir /root/.ssh) plants a key just like the shell does.
func TestRedisPayloadKeyIsAPlantedKey(t *testing.T) {
	b := testBrain(t)
	b.onLure(lureLine("198.51.100.7", "redis", "payload", "\n\n"+testKeyRSA+" mdrfckr\n\n"))
	if p := b.S.Profiles["198.51.100.7"]; p == nil || len(p.Keys) != 1 || p.Keys[0] != "ssh-rsa "+testFPRSA {
		t.Fatalf("redis key not on the profile: %+v", p)
	}
	k := b.wk.Keys[testFPRSA]
	if k == nil || k.Times != 1 || !k.IPs["198.51.100.7"] || k.Comment != "mdrfckr" {
		t.Fatalf("redis key not in the week: %+v", k)
	}
}

// The same key from many addresses is one row: times, addresses, first and last seen.
func TestWeeklyReportListsPlantedKeys(t *testing.T) {
	b := testBrain(t)
	for i, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.2"} {
		b.bestCommand(ip, "echo "+testKeyRSA+" mdrfckr >> ~/.ssh/authorized_keys", false)
		_ = i
	}
	b.bestCommand("203.0.113.9", "echo "+testKeyED+" >> ~/.ssh/authorized_keys", false)
	k := b.wk.Keys[testFPRSA]
	if k == nil || k.Times != 3 || len(k.IPs) != 2 || k.First.IsZero() || k.Last.Before(k.First) {
		t.Fatalf("week key: %+v", k)
	}
	sec := section(renderReport(b.wk, nil, Seen{}, nil, testMeta), "Planted SSH keys")
	if !strings.Contains(sec, testFPRSA) || !strings.Contains(sec, "mdrfckr") || !strings.Contains(sec, "| 3 | 2 |") {
		t.Fatalf("report section:\n%s", sec)
	}
	if !strings.Contains(sec, testFPED) {
		t.Fatalf("second key missing:\n%s", sec)
	}
	if strings.Index(sec, testFPRSA) > strings.Index(sec, testFPED) {
		t.Fatal("most planted key first")
	}
}

// A key goes in the week once per plant, and a week read back keeps it.
func TestWeekKeysSurviveSaveAndLoad(t *testing.T) {
	b := testBrain(t)
	b.bestCommand("198.51.100.1", "echo "+testKeyED+" >> ~/.ssh/authorized_keys", false)
	b.weekSave()
	c := newBrain(config{DataDir: b.cfg.DataDir, DashUser: "admin"})
	if k := c.wk.Keys[testFPED]; k == nil || k.Times != 1 {
		t.Fatalf("after reload: %+v", c.wk.Keys)
	}
}
