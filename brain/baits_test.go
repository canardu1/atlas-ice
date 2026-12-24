package main

import (
	"slices"
	"testing"
)

func TestBaitsInShellCommands(t *testing.T) {
	cases := []struct {
		cmd  string
		want []string // tile ids
		big  bool     // a read or a copy, not just a look
	}{
		{"cat ~/.bitcoin/wallet.dat", []string{"wallet"}, true},
		{"bitcoin-cli getwalletinfo", []string{"wallet"}, false},
		{"ls -la ~/.bitcoin", []string{"wallet"}, false},
		{"ls -la ~/.local/share/TelegramDesktop/tdata /dev/ttyGSM* /var/spool/sms/*", []string{"sessions"}, false},
		{"locate D877F783D5D3EF8Cs", []string{"sessions"}, false},
		{"ps aux | grep smsd; ls /var/spool/sms", []string{"sessions"}, false}, // the grep reads something else
		{"cat /var/spool/sms/incoming/GSM1.a8Kd2f", []string{"sessions"}, true},
		{"cd /home/accounting && tar czf - .local/share/TelegramDesktop | base64", []string{"sessions"}, true},
		{"scp -f /home/accounting/.local/share/TelegramDesktop/tdata/key_datas", []string{"sessions"}, true},
		{"cat /root/.aws/credentials", []string{"cloudkeys"}, true},
		{"grep -r sk-proj- /root", []string{"aikeyfiles"}, true},
		{"cat ~/.git-credentials", []string{"gittokens"}, true},
		{"cat .env", []string{"envcfg"}, true},
		{"cat /root/.my.cnf", []string{"envcfg"}, true},
		{"cat ~/.ssh/id_rsa", []string{"sshkeys"}, true},
		{"cat /etc/shadow", []string{"sshkeys"}, true},
		{"cat /srv/invoices/bank_credentials.txt", []string{"sshkeys", "custdata"}, true},
		{"mysqldump --all-databases", []string{"custdata"}, true},
		{"ls /srv/invoices", []string{"custdata"}, false},
		// planting a key is persistence, not theft
		{"echo ssh-rsa AAAA >> ~/.ssh/authorized_keys", nil, false},
		{"uname -a", nil, false},
	}
	for _, c := range cases {
		got := baitsIn(c.cmd)
		ids := []string{}
		for _, h := range got {
			ids = append(ids, h.id)
			if h.big != c.big {
				t.Errorf("%q: %s big=%v, want %v", c.cmd, h.id, h.big, c.big)
			}
		}
		if !slices.Equal(ids, append([]string{}, c.want...)) {
			t.Errorf("%q: got %v, want %v", c.cmd, ids, c.want)
		}
	}
}

func TestWebBaitTile(t *testing.T) {
	for path, want := range map[string]string{
		"/.bitcoin/wallet.dat on x": "wallet", "/wallet.dat on x": "wallet",
		"/.aws/credentials on x": "cloudkeys", "/api_keys.txt on x": "aikeyfiles", "/.config/ai_keys.txt on x": "aikeyfiles",
		"/.git/config on x": "gittokens", "/.env on x": "envcfg", "/.env.production on x": "envcfg", "/wp-config.php.bak on x": "envcfg",
		"/customers.csv on x": "custdata", "/backup.sql on x": "custdata", "/billing.sql on x": "custdata",
		"/something-else on x": "envcfg",
	} {
		if got := webBaitTile(path); got != want {
			t.Errorf("%s: got %s, want %s", path, got, want)
		}
	}
}

func TestShellBaitCountsOnItsTile(t *testing.T) {
	b := testBrain(t)
	b.mu.Lock()
	b.bestCommand("1.2.3.4", "cat /root/.bitcoin/wallet.dat", false)
	b.bestCommand("1.2.3.4", "ls /root/.bitcoin", false)
	b.mu.Unlock()
	d := b.S.Decoys["wallet"]
	if d == nil || d.Hits != 2 || d.Big != 1 {
		t.Fatalf("wallet tile: %+v", d)
	}
}

func TestWebBaitCountsOnItsTile(t *testing.T) {
	b := testBrain(t)
	b.onLure(`{"t":"2026-12-16T10:00:00Z","trap":"bait","ip":"1.2.3.4","action":"file","detail":"/.aws/credentials on x"}`)
	if d := b.S.Decoys["cloudkeys"]; d == nil || d.Big != 1 {
		t.Fatalf("cloudkeys tile: %+v", d)
	}
	if b.S.Decoys["bait"] != nil {
		t.Fatal("the old bait tile should not count any more")
	}
}
