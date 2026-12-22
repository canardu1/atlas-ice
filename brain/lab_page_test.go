package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestLabPage(t *testing.T) {
	_, h := labAPIBrain(t)
	for _, p := range []string{"/lab", "/lab.html"} {
		if w := do(h, "GET", p, ""); w.Code != 401 {
			t.Errorf("%s without a password: %d", p, w.Code)
		}
		if w := do(h, "GET", p, basicPW); w.Code != 200 || !strings.Contains(w.Body.String(), "Autopsy") {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	// scripts written by attackers are shown here: nothing may ever be read as HTML
	if m := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(`).Find(labHTML); m != nil {
		t.Errorf("lab.html uses %s", m)
	}
}

// The conversion lives on the server, where passwords are masked, and nowhere else.
func TestLabPageDecodesOnTheServer(t *testing.T) {
	page := string(labHTML)
	if !strings.Contains(page, "api/lab/decode") {
		t.Error("no decode bench")
	}
	for _, x := range []string{"atob(", "DecompressionStream"} {
		if strings.Contains(page, x) {
			t.Errorf("lab.html converts text by itself: %s", x)
		}
	}
}

func TestLabPageHasTheTraceBoard(t *testing.T) {
	for _, x := range []string{"api/lab/trace", "not proof of who they are", "in the logs still on disk"} {
		if !strings.Contains(string(labHTML), x) {
			t.Errorf("lab.html: no %q", x)
		}
	}
}

// The lab is private: its link starts hidden and only a private page shows it.
func TestLabLinkIsHiddenOnPublicPages(t *testing.T) {
	for name, page := range map[string][]byte{"index": indexHTML, "charts": chartsHTML} {
		if !regexp.MustCompile(`<a class="navlink" id="labLink" href="lab" hidden>`).Match(page) {
			t.Errorf("%s: no hidden link to the lab", name)
		}
	}
}

func TestLabCountsItsXP(t *testing.T) {
	b, _ := labStudied(t)
	labVisitOf(b, labT0, "ssh", "198.51.100.8", labDrop)
	if b.lab.XP != 80 {
		t.Fatalf("%d XP", b.lab.XP)
	}
}
