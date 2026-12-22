package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// labStudied is a brain with labDrop named "Tin Oracle".
func labStudied(t *testing.T) (*brain, *labStrain) {
	t.Helper()
	b := testBrain(t)
	labVisitOf(b, labT0, "ssh", "198.51.100.7", labDrop)
	f := b.lab.Finds[0]
	st, rules, err := b.labVerdict(f.ID, "new", []string{"other", "download", "run", "mine"}, " Tin Oracle ", "note", "https://example.com/a")
	if err != nil || st == nil || len(rules) != 4 || rules[1] != "download" {
		t.Fatalf("%v %v %v", st, rules, err)
	}
	return b, st
}

func TestLabVerdictNeedsAnAnswer(t *testing.T) {
	b := testBrain(t)
	labVisitOf(b, labT0, "ssh", "198.51.100.7", labDrop)
	id, ok := b.lab.Finds[0].ID, []string{"other", "download", "run", "mine"}
	for name, c := range map[string]struct {
		v, name, src string
		tags         []string
	}{
		"no name": {"new", "  ", "", ok}, "a step missing": {"new", "x", "", ok[:3]}, "an empty tag": {"new", "x", "", []string{"other", "", "run", "mine"}},
		"unknown technique": {"new", "x", "", []string{"other", "nope", "run", "mine"}}, "unknown verdict": {"maybe", "x", "", ok},
		"variant of nothing": {"variant", "", "", ok}, "script link": {"new", "x", "javascript:alert(1)", ok},
		"long name": {"new", strings.Repeat("x", 61), "", ok},
	} {
		if _, _, err := b.labVerdict(id, c.v, c.tags, c.name, "", c.src); !errors.Is(err, errLabInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(b.lab.Finds) != 1 || len(b.lab.Strains) != 0 || b.game().XP != 0 {
		t.Fatal("a refused verdict must change nothing")
	}
}

func TestLabNewStrain(t *testing.T) {
	b, st := labStudied(t)
	if len(b.lab.Finds) != 0 || st.Name != "Tin Oracle" || st.IPCount != 1 || st.Traps["ssh"] != 1 || len(st.Seq) != 4 || b.game().TodaySrc["lab"] != 20 {
		t.Fatalf("%+v xp %v", st, b.game().TodaySrc)
	}
	if b.game().Unlocked["lab_first"] == "" {
		t.Error("the first strain is an achievement")
	}
	if _, _, err := b.labVerdict("gone", "noise", nil, "", "", ""); !errors.Is(err, errLabGone) {
		t.Errorf("a closed find: %v", err)
	}
	labVisitOf(b, labT0, "ssh", "198.51.100.8", labFresh(1))
	f := b.lab.Finds[0]
	if _, _, err := b.labVerdict(f.ID, "new", []string{"other"}, "tin oracle", "", ""); !errors.Is(err, errLabInput) {
		t.Errorf("a name already taken: %v", err)
	}
}

func TestLabNoise(t *testing.T) {
	b := testBrain(t)
	labVisitOf(b, labT0, "ssh", "198.51.100.7", labDrop)
	if _, _, err := b.labVerdict(b.lab.Finds[0].ID, "noise", nil, "", "", ""); err != nil {
		t.Fatal(err)
	}
	labVisitOf(b, labT0, "ssh", "198.51.100.8", labDrop)
	if len(b.lab.Finds) != 0 || len(b.lab.Strains) != 0 || b.game().XP != 0 {
		t.Fatal("noise brings no XP and does not come back")
	}
}

func TestLabSighting(t *testing.T) {
	b, st := labStudied(t)
	labVisitOf(b, labT0.Add(time.Hour), "ssh", "198.51.100.8", strings.ReplaceAll(labDrop, "a1", "b7"))
	if st.IPCount != 1 {
		t.Fatal("another file name with other letters is not the same shape")
	}
	same := strings.ReplaceAll(labDrop, "a1", "a9")
	labVisitOf(b, labT0.Add(2*time.Hour), "ssh", "198.51.100.8", "uname", same)
	labVisitOf(b, labT0.Add(3*time.Hour), "ssh", "198.51.100.8", same)
	if st.IPCount != 2 || st.Seen != 2 || b.game().TodaySrc["lab"] != 80 {
		t.Fatalf("%d IPs, seen %d, xp %v", st.IPCount, st.Seen, b.game().TodaySrc)
	}
	labVisitOf(b, labT0.Add(26*time.Hour), "telnet", "198.51.100.9", same)
	if st.Traps["telnet"] != 1 || b.game().TodaySrc["lab"] != 140 || b.game().Unlocked["lab_two_traps"] == "" {
		t.Fatalf("%v, xp %v", st.Traps, b.game().TodaySrc)
	}
	for i := 0; i < 600; i++ {
		b.labSighting(st, "ssh", labWord(i), labT0)
	}
	if len(st.IPs) != labIPsMax || st.IPCount != 603 || b.game().Unlocked["lab_ten_ips"] == "" {
		t.Fatalf("%d kept, %d counted", len(st.IPs), st.IPCount)
	}
}

// A common command inside a strain must not pass every bot for that strain.
func TestLabCommonCommandIsNoSighting(t *testing.T) {
	b := testBrain(t)
	labVisitOf(b, labT0, "ssh", "198.51.100.7", "crontab -l", labDrop)
	f := b.lab.Finds[0]
	st, _, err := b.labVerdict(f.ID, "new", strings.Fields(strings.Repeat("other ", len(f.Steps))), "Pair", "", "")
	if err != nil {
		t.Fatal(err)
	}
	labVisitOf(b, labT0, "ssh", "198.51.100.8", "crontab -l")
	if st.Seen != 0 {
		t.Fatal("crontab -l alone is not the strain")
	}
	labVisitOf(b, labT0, "ssh", "198.51.100.9", "crontab -l", labDrop)
	if st.Seen != 1 {
		t.Fatal("the whole thing is")
	}
}

func TestLabVariant(t *testing.T) {
	b, st := labStudied(t)
	labVisitOf(b, labT0, "ssh", "198.51.100.8", labDrop+"; rm -f a1")
	if len(b.lab.Finds) != 1 || b.lab.Finds[0].Kind != "variant" || b.lab.Finds[0].Near != st.ID || !strings.Contains(b.lab.Finds[0].Why, "1 line changed") {
		t.Fatalf("%+v", b.lab.Finds)
	}
	f := b.lab.Finds[0]
	if _, _, err := b.labVerdict(f.ID, "variant", []string{"other", "download", "run", "mine", "delete"}, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if st.Variants != 1 || len(st.Shapes) != 2 || len(st.Steps) != 5 || st.IPCount != 2 || st.Note != "note" || len(b.lab.Strains) != 1 {
		t.Fatalf("%+v", st)
	}
	labVisitOf(b, labT0, "ssh", "198.51.100.9", labDrop+"; rm -f a1")
	labVisitOf(b, labT0, "ssh", "198.51.100.10", labDrop)
	if st.Seen != 2 {
		t.Fatalf("both forms are the strain: seen %d", st.Seen)
	}
}

func TestLabEdit(t *testing.T) {
	b, st := labStudied(t)
	if err := b.labEdit(st.ID, "Tin Oracle", "better", ""); err != nil || st.Note != "better" || st.Source != "" {
		t.Fatalf("%v %+v", err, st)
	}
	if err := b.labEdit(st.ID, "", "", ""); !errors.Is(err, errLabInput) {
		t.Error("a name is needed")
	}
	if err := b.labEdit("nope", "x", "", ""); !errors.Is(err, errLabGone) {
		t.Error("no such strain")
	}
}

func TestLabStaysPrivate(t *testing.T) {
	b := testBrain(t)
	priv, pub := make(chan []byte, 200), make(chan []byte, 200)
	b.clients[priv], b.publicClients[pub] = true, true
	labVisitOf(b, labT0, "ssh", "198.51.100.7", labDrop)
	b.labVerdict(b.lab.Finds[0].ID, "new", []string{"other", "download", "run", "mine"}, "Tin Oracle", "", "")
	labVisitOf(b, labT0, "ssh", "198.51.100.8", labDrop)
	drain := func(c chan []byte) (s string) {
		for len(c) > 0 {
			s += string(<-c)
		}
		return
	}
	if s := drain(priv); !strings.Contains(s, "Tin Oracle") || !strings.Contains(s, "event: lab") {
		t.Errorf("the dashboard hears of it: %s", s)
	}
	if s := drain(pub); strings.Contains(s, "Tin Oracle") || strings.Contains(s, "event: lab") {
		t.Errorf("the public page must not: %s", s)
	}
}
