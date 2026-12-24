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
		if w := do(h, "GET", p, basicPW); w.Code != 200 || !strings.Contains(w.Body.String(), "Who to tell") {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	// scripts written by attackers are shown here: nothing may ever be read as HTML
	if m := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(`).Find(labHTML); m != nil {
		t.Errorf("lab.html uses %s", m)
	}
}

// The conversion lives on the server, where passwords are masked, and nowhere else.
// The page never links to, or loads, an address an attacker left.
func TestLabPageNeverOpensAnAddress(t *testing.T) {
	page := string(labHTML)
	for _, x := range []string{"atob(", "DecompressionStream", "s.source,", "href:", "window.open", "location.href"} {
		if strings.Contains(page, x) {
			t.Errorf("lab.html has %s", x)
		}
	}
	for _, x := range []string{"We never open these addresses ourselves", "not proof", "never by opening the address"} {
		if !strings.Contains(page, x) {
			t.Errorf("lab.html: no %q", x)
		}
	}
}

// Every state the brain can give has its words on the page.
func TestLabPageNamesEveryState(t *testing.T) {
	names := regexp.MustCompile(`const NAME=\{(.+)\};`).FindSubmatch(labHTML)
	if names == nil {
		t.Fatal("no names")
	}
	for _, x := range []string{"new", "wait", "known", "unsure", "covered", "old", "gone", "skip", "sent", "up", "down", "unknown"} {
		if !strings.Contains(string(names[1]), x+":'") {
			t.Errorf("no words for %q", x)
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
