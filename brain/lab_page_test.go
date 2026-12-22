package main

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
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

func labPageJSON(t *testing.T, name string, into any) {
	t.Helper()
	page, err := os.ReadFile("public/lab.html")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^const ` + name + `=(.+);$`).FindSubmatch(page)
	if m == nil {
		t.Fatalf("no %s in the page", name)
	}
	if err := json.Unmarshal(m[1], into); err != nil {
		t.Fatal(name, err)
	}
}

func TestLabGuideExplainsEveryTechnique(t *testing.T) {
	what := map[string]string{}
	labPageJSON(t, "WHAT", &what)
	for _, x := range labTechs {
		if what[x.ID] == "" {
			t.Errorf("%s has no explanation", x.ID)
		}
		delete(what, x.ID)
	}
	if len(what) > 0 {
		t.Errorf("explained, but not a technique: %v", what)
	}
}

// The practice case answers from the page: it must teach what the server does.
func TestLabPracticeCaseMatchesTheServer(t *testing.T) {
	var finds []struct {
		ID, Trap, IP, Title, Under string
		Steps, Rules               []string
		Encoded                    []int
	}
	labPageJSON(t, "PRACTICE", &finds)
	if len(finds) != 2 || finds[0].Trap == finds[1].Trap {
		t.Fatalf("want two finds on two traps: %+v", finds)
	}
	var in [2]map[string]bool
	for i, f := range finds {
		in[i] = map[string]bool{}
		if got := labEncodedSteps(f.Steps); !slices.Equal(got, f.Encoded) {
			t.Errorf("%s: encoded %v, the server says %v", f.ID, f.Encoded, got)
		}
		text := slices.Clone(f.Steps)
		for _, n := range f.Encoded {
			l, err := labLayerOf(f.Steps[n], []string{"base64"})
			if err != nil || l.More || l.Text != f.Under {
				t.Fatalf("%s step %d: %+v %v", f.ID, n, l, err)
			}
			text = append(text, l.Text)
		}
		for n, s := range f.Steps {
			if labRule(s) != f.Rules[n] {
				t.Errorf("%s step %d: rule %s, the server says %s", f.ID, n, f.Rules[n], labRule(s))
			}
		}
		for _, s := range text {
			for _, p := range labSplit(s) {
				if p.Frag && !labCommon(p.T) {
					in[i][p.T] = true
				}
			}
		}
	}
	var both []string
	for w := range in[0] {
		if in[1][w] {
			both = append(both, w)
		}
	}
	if len(both) != 1 {
		t.Errorf("one fragment must tie them, not %v", both)
	}
}

// While it is on, nothing goes to the server.
func TestLabPracticeStaysOnThePage(t *testing.T) {
	page, _ := os.ReadFile("public/lab.html")
	s := string(page)
	for _, f := range []string{"const post=async(path,body)=>{\n  if(play)return ", "  if(play)D=structuredClone(play.data);\n  else try{\n    const r=await fetch('api/lab'"} {
		if !strings.Contains(s, f) {
			t.Errorf("missing %q", f)
		}
	}
	if n := strings.Count(s, "fetch("); n != 2 {
		t.Errorf("%d calls to the server, want load and post only", n)
	}
}
