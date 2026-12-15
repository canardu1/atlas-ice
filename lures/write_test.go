package main

import (
	"strings"
	"testing"
)

// Every write to the fake Redis is logged under its own action so the brain
// can ban the writer: reads stay "cmd".
func TestRedisWritesAreLoggedAsWrites(t *testing.T) {
	logged := captureLog(t)
	redisTalk(t,
		"SET crack_back redteam",
		"DEL backup:billing",
		"MSET a 1 b 2",
		"EVAL \"return 1\" 0",
		"GET backup:billing",
		"HGETALL invoices:last",
	)
	out := logged()
	for _, want := range []string{
		`"action":"set","detail":"crack_back redteam"`,
		`"action":"del","detail":"DEL backup:billing"`,
		`"action":"write","detail":"MSET a 1 b 2"`,
		`"action":"write","detail":"EVAL \"return 1\" 0"`,
		`"action":"cmd","detail":"HGETALL invoices:last"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("want %q in log, got\n%s", want, out)
		}
	}
	if strings.Contains(out, `"GET backup:billing"`) {
		t.Fatal("reads are not writes")
	}
}

// The classic drop: CONFIG SET dir + dbfilename, then SAVE — the save is a write.
func TestRedisSaveIsAWrite(t *testing.T) {
	logged := captureLog(t)
	redisTalk(t, "CONFIG SET dir /root/.ssh", "CONFIG SET dbfilename authorized_keys", "SAVE")
	out := logged()
	if !strings.Contains(out, `"action":"write","detail":"SAVE"`) {
		t.Fatalf("SAVE should be logged as a write, got\n%s", out)
	}
}

// EXISTS is a read: only DEL/UNLINK log "del".
func TestRedisExistsIsNotAWrite(t *testing.T) {
	logged := captureLog(t)
	redisTalk(t, "EXISTS backup:billing", "UNLINK backup:billing")
	out := logged()
	if strings.Count(out, `"action":"del"`) != 1 || strings.Contains(out, `"action":"cmd","detail":"EXISTS`) {
		t.Fatalf("EXISTS must not log a write, got\n%s", out)
	}
}
