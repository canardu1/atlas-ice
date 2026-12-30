package main

import (
	"regexp"
	"strings"
	"testing"
)

func pagesWithMenu() map[string][]byte {
	return map[string][]byte{"index.html": indexHTML, "charts.html": chartsHTML, "city.html": cityHTML, "machine.html": machineHTML,
		"perimeter.html": perimeterHTML, "cover.html": coverHTML, "lab": labHTML, "braindance": braindanceHTML, "icebreaker": breakerHTML}
}

var reMenu = regexp.MustCompile(`(?s)<nav class="decks".*?</nav>`)

// Each page carries its own copy of the menu: the same pages, in the same order,
// with the page you are on marked. Only the mark may differ.
func TestPagesShareTheSameMenu(t *testing.T) {
	const here = ` aria-current="page"`
	want := strings.Replace(reMenu.FindString(string(indexHTML)), here, "", 1)
	if want == "" {
		t.Fatal("index.html has no menu")
	}
	for name, page := range pagesWithMenu() {
		menu := reMenu.FindString(string(page))
		if strings.Replace(menu, here, "", 1) != want {
			t.Errorf("%s has a different menu: copy the block from index.html", name)
		}
		if !strings.Contains(menu, `href="`+name+`"`+here) {
			t.Errorf("%s does not mark itself in the menu", name)
		}
	}
}

// The public pages carry the menu too: what is private starts hidden there.
func TestMenuHidesPrivatePages(t *testing.T) {
	menu := reMenu.FindString(string(indexHTML))
	for _, p := range []string{"machine.html", "perimeter.html", "cover.html", "lab", "braindance", "icebreaker"} {
		if !regexp.MustCompile(`<a id="\w+" href="` + regexp.QuoteMeta(p) + `" hidden>`).MatchString(menu) {
			t.Errorf("the link to %s does not start hidden", p)
		}
	}
}

// A filter left out of a keyframe drifts through the whole animation: the logo
// spent six seconds turning orange.
func TestLogoGlitchKeepsItsColor(t *testing.T) {
	for name, page := range pagesWithMenu() {
		for _, m := range regexp.MustCompile(`@keyframes gl\{.*`).FindAllString(string(page), -1) {
			if !strings.Contains(m, "0%,92%,100%{transform:none;filter:none}") || !strings.Contains(m, "95%{transform:translate(-2px,1px);filter:none}") {
				t.Errorf("%s: the logo changes color outside the glitch: %s", name, m)
			}
		}
	}
}

// A bar twice as tall is not twice as many on these charts: they say so.
func TestCompressedScalesAreExplained(t *testing.T) {
	for _, title := range []string{"Signal <em>scope", "Bait <em>matrix", "Kill <em>chain", "Specimen <em>spectrum"} {
		_, rest, ok := strings.Cut(string(chartsHTML), "<h2>"+title+"</em></h2>")
		if text, _, _ := strings.Cut(rest, "</div>"); !ok || !strings.Contains(text, "scale is compressed") {
			t.Errorf("%s: no word about the compressed scale", title)
		}
	}
}

// A script that looks up an element the page no longer has stops at that line
// and leaves the rest of the page empty.
func TestScriptsOnlyLookUpElementsThatExist(t *testing.T) {
	lookup := regexp.MustCompile(`\$\('([\w-]+)'\)`)
	for f, b := range pagesWithMenu() {
		for _, m := range lookup.FindAllSubmatch(b, -1) {
			id := string(m[1])
			if !regexp.MustCompile(`(id="|id='|id=|id:'|id=\\")` + id + `\b`).Match(b) {
				t.Errorf("%s: the script looks up #%s, which is not in the page", f, id)
			}
		}
	}
}

// On a phone the city's controls sit behind one button: spread out they cover the scene.
func TestCityControlsFoldOnAPhone(t *testing.T) {
	page := string(cityHTML)
	if !regexp.MustCompile(`<button[^>]* id="opt"[^>]* aria-expanded="false"[^>]* aria-controls="opts"`).MatchString(page) {
		t.Error("no button that says it opens the view options")
	}
	opts := regexp.MustCompile(`(?s)<div id="opts">.*?<details class="menu">`).FindString(page)
	for _, id := range []string{"mus", "sfx", "by", "tw"} {
		if !strings.Contains(opts, `id="`+id+`"`) {
			t.Errorf("%s is outside the folding options", id)
		}
	}
}

// A new install has no data for hours: every panel says so in words.
func TestEmptyPanelsSayWhatIsMissing(t *testing.T) {
	index, cover := string(indexHTML), string(coverHTML)
	if strings.Contains(index, `class="empty">–<`) {
		t.Error("an empty panel shows only a dash")
	}
	for _, s := range []string{"New ones appear here by themselves", "No countries yet", "No species yet", "No commands yet"} {
		if !strings.Contains(index, s) {
			t.Errorf("index.html never says %q", s)
		}
	}
	if !regexp.MustCompile(`<section[^>]* id="quiet" hidden>`).MatchString(cover) || !strings.Contains(cover, `$('quiet').hidden=on`) {
		t.Error("the Cover deck is a blank page before the first visit")
	}
}

// The browser's own gray checkbox looks like a disabled one on this background.
func TestCheckboxesFollowTheTheme(t *testing.T) {
	page := string(indexHTML)
	if strings.Contains(page, "accent-color") || !strings.Contains(page, "input[type=checkbox]{appearance:none") {
		t.Error("checkboxes are drawn by the browser")
	}
}

// The report quotes what attackers typed: it is laid out as elements and text, never as HTML.
func TestWeeklyReportIsLaidOutSafely(t *testing.T) {
	page := string(indexHTML)
	if regexp.MustCompile(`<pre[^>]* id="repView"`).MatchString(page) {
		t.Error("the report shows its Markdown signs")
	}
	fn := regexp.MustCompile(`(?s)const mdView=.*?\n};\n`).FindString(page)
	if fn == "" {
		t.Fatal("no mdView")
	}
	for _, bad := range []string{"innerHTML", "insertAdjacentHTML", "outerHTML", "href"} {
		if strings.Contains(fn, bad) {
			t.Errorf("mdView uses %s on attacker text", bad)
		}
	}
	if !strings.Contains(page, "$('repView').replaceChildren(mdView(text))") {
		t.Error("the report is not laid out")
	}
}

// A row cut at the edge needs a sign that it goes on, and a way to move it without a trackpad.
func TestLatestCardsCanBeMoved(t *testing.T) {
	page := string(indexHTML)
	for _, s := range []string{`id="cardsL" aria-label="Previous cards"`, `id="cardsR" aria-label="More cards"`, ".cards.r{", ".cards.l{"} {
		if !strings.Contains(page, s) {
			t.Errorf("missing %s", s)
		}
	}
}

// A trap that is off is still worth reading: dim it with the border, not by fading the text.
func TestDisabledTrapStaysReadable(t *testing.T) {
	if regexp.MustCompile(`\.tile\.off\{[^}]*opacity`).Match(machineHTML) {
		t.Error("a disabled trap is faded")
	}
}
