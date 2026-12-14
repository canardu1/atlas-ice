package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestReportListsCredentialsTried(t *testing.T) {
	w := newWeek(mustTime("2026-12-09T10:00:00Z"))
	w.login("root", "123456")
	w.login("root", "123456")
	w.login("admin", "")
	sec := section(renderReport(w, nil, Seen{}, nil, testMeta), "Credentials tried")
	for _, want := range []string{"3 login attempts", "| `root / 123456` | 2 |", "| `admin / (empty)` | 1 |", "| `root` | 2 |", "| `123456` | 2 |"} {
		if !strings.Contains(sec, want) {
			t.Fatalf("credentials section misses %q:\n%s", want, sec)
		}
	}
}

func TestReportAppendixListsEveryCommand(t *testing.T) {
	w := newWeek(mustTime("2026-12-09T10:00:00Z"))
	for i := 0; i < 25; i++ {
		w.cmd(fmt.Sprintf("cat /etc/file%c", 'a'+i))
	}
	sec := section(renderReport(w, nil, Seen{}, nil, testMeta), "All commands")
	for i := 0; i < 25; i++ {
		if c := fmt.Sprintf("cat /etc/file%c", 'a'+i); !strings.Contains(sec, c) {
			t.Fatalf("appendix misses %q", c)
		}
	}
}

func TestStatelessLoginCountsInWeek(t *testing.T) {
	b := testBrain(t)
	b.onShell(`{"event":{"Protocol":"SSH","SourceIp":"5.5.5.5","Status":"Stateless","User":"root","Password":"toor"}}`)
	if b.wk.Logins["root / toor"] != 1 || b.wk.LoginTries != 1 {
		t.Fatalf("login not counted: %v %d", b.wk.Logins, b.wk.LoginTries)
	}
}
