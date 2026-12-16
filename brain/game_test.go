package main

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestRanksUpTo30(t *testing.T) {
	for lv, want := range map[int]string{19: "Black Ice", 20: "Daemon Warden", 25: "Neural Sentinel", 30: "Zero-Day Oracle"} {
		if got := rankOf(lv); got != want {
			t.Errorf("rankOf(%d) = %q, want %q", lv, got, want)
		}
	}
}

// From level 11 to 30 every level unlocks exactly one cosmetic.
func TestOneUnlockPerLevel(t *testing.T) {
	ids := map[string]bool{}
	per := map[int]int{}
	for _, u := range unlocks {
		if ids[u.ID] {
			t.Errorf("duplicate unlock %s", u.ID)
		}
		ids[u.ID] = true
		per[u.Lv]++
		if u.Kind == "theme" && u.Color == "" {
			t.Errorf("theme %s without a color", u.ID)
		}
		if kindLabel[u.Kind] == "" {
			t.Errorf("unlock %s has unknown kind %q", u.ID, u.Kind)
		}
	}
	for lv := 11; lv <= 30; lv++ {
		if per[lv] != 1 {
			t.Errorf("level %d has %d unlocks", lv, per[lv])
		}
	}
}

func TestAchievementsUnique(t *testing.T) {
	if len(achievements) != 43 {
		t.Fatalf("%d achievements, want 43", len(achievements))
	}
	ids := map[string]achDef{}
	for _, a := range achievements {
		if _, dup := ids[a.ID]; dup {
			t.Errorf("duplicate achievement %s", a.ID)
		}
		ids[a.ID] = a
	}
	for _, id := range []string{"ghost_shell", "eternal_sleep", "bestiary_master"} {
		if !ids[id].Secret {
			t.Errorf("%s should be secret", id)
		}
	}
}

func achView(b *brain, id string) map[string]any {
	for _, a := range b.gameView()["achievements"].([]map[string]any) {
		if a["id"] == id {
			return a
		}
	}
	return nil
}

// A locked secret gives nothing away: no name, no description, no progress.
func TestSecretHiddenInView(t *testing.T) {
	b := testBrain(t)
	a := achView(b, "ghost_shell")
	if a == nil || a["name"] != "???" || a["desc"] != "???" || a["secret"] != true {
		t.Fatalf("locked secret: %v", a)
	}
	if _, ok := a["progress"]; ok {
		t.Fatalf("locked secret shows progress: %v", a)
	}
	if _, ok := a["target"]; ok {
		t.Fatalf("locked secret shows its target: %v", a)
	}
	b.game().MaxCmdsIP = 100
	b.checkAchievements()
	if a := achView(b, "ghost_shell"); a["name"] != "Ghost in the shell" || a["unlocked"] != true {
		t.Fatalf("unlocked secret: %v", a)
	}
}

// The state saved by the release before this one loads and keeps working.
func TestOldStateLoads(t *testing.T) {
	var g Game
	if err := json.Unmarshal([]byte(`{"xp":10098,"unlocked":{"explorer":"2026-12-01"}}`), &g); err != nil {
		t.Fatal(err)
	}
	b := testBrain(t)
	b.S.Game = &g
	b.checkAchievements()
	b.gameView()
	if levelOf(b.game().XP) != 10 || b.game().Unlocked["explorer"] != "2026-12-01" {
		t.Fatalf("state changed: xp %d unlocked %v", b.game().XP, b.game().Unlocked)
	}
}

func TestNewTiersFire(t *testing.T) {
	b := testBrain(t)
	g := b.game()
	g.Bans = 5000
	for i := 0; i < 60; i++ {
		g.Seen[fmt.Sprintf("C%02d", i)] = true
	}
	g.MaxTrap = (72 * time.Hour).Seconds()
	b.checkAchievements()
	for _, id := range []string{"glacier", "cartographer", "eternal_sleep"} {
		if g.Unlocked[id] == "" {
			t.Errorf("%s not unlocked", id)
		}
	}
	if g.Unlocked["permafrost"] != "" || g.Unlocked["atlas"] != "" {
		t.Errorf("next tier unlocked too early: %v", g.Unlocked)
	}
}
