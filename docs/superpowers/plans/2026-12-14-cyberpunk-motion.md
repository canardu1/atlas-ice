# Cyberpunk motion — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the dashboard feel like a cyberpunk console: sections that reveal themselves, family graphs that build and pulse, bars and numbers that move, a light ambient layer and stronger reactions to bans and bosses.

**Architecture:** Presentation only, all in `brain/public/index.html`.
- A small motion layer (one IntersectionObserver, a `scramble` helper, CSS classes `.rv`/`.in`) drives the reveals.
- Families get build, pulse and hover effects on top of the existing SVG from `famSVG`.
- The ambient effects and event reactions hook into the existing `boot`, `countTo`, `fx` and toast code.
- Everything is off when `STILL` (reduced motion) is true.

**Tech Stack:** vanilla JS, CSS animations, Web Animations API, SVG; Go embed (unchanged); Chrome (browser pane and headless) for checks.

**Spec:** `docs/superpowers/specs/2026-12-14-cyberpunk-motion-design.md`

## Global Constraints

- **One file.** Everything goes in `brain/public/index.html`: no new libraries, no build step, no new server data. The private and public pages are the same.
- **Reduced motion.** When `STILL` is true (or the global reduced-motion CSS rule applies), none of these animations run and everything shows in its final state.
- **At rest only `transform` and `opacity` animate.** Family pulses stop off-screen and when `document.hidden`.
- **Text stays real.** A scrambled title ends on its exact original text; screen readers always get the real text.
- **Demo mode** (page opened alone) shows everything.
- **Conventions.**
  - Copy in the page is English; commits are English and end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  - Tests that must stay green: `cd brain && go vet ./... && go test ./...`.

## How checks run

There is no JS test harness. Each task's failing check and passing check run in the browser pane on the demo page:
- **Demo page:** serve it with `cd brain/public && python3 -m http.server 8797 --bind 127.0.0.1`, then open `http://127.0.0.1:8797/index.html`. Use `#public` for the public layout.
- **Front tab:** the tab must be in front, or rAF and animations are paused.
- **Boot:** clear `sessionStorage` first if the boot must be seen.
- **Reduced motion:** check it with headless Chrome:
  ```bash
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --force-prefers-reduced-motion --window-size=1440,4000 --virtual-time-budget=6000 --screenshot=OUT.png URL
  ```

## Review Focus

1. **Redraws.** Families, bars and walls are redrawn with `innerHTML` on every state update and SSE event. A build or reveal must not replay on every redraw: once per family name and per section per page load.
2. **Titles with markup.** An `h2` such as `Fake <span>shell</span>` must keep its inner span and colour after scrambling, and must not be left mid-scramble when redrawn or scrolled fast.
3. **Long-open tab.** After 10 minutes at rest the page must not pile up timers, animations or DOM nodes (pulses removed after they finish).
4. **Hidden sections.** Sections with `hidden` (famBox, bestBox, …) are revealed later by data. Their reveal must still fire when they become visible.
5. **Bursts.** A burst of bans (many stage-3 events in a second) gives at most one red wave per 10 s, never a stack.

---

### Task 1: Section reveals and title scramble

**Files:** Modify `brain/public/index.html` (CSS block, a new `/* ---------- motion ---------- */` script block placed right after `const STILL=…`).

**Interfaces:**
- Produces:
  - `onSeen(el, fn)`: calls `fn(el)` once, the first time `el` is at least 15 % visible. It works for elements that are `hidden` now and shown later. It is backed by one shared IntersectionObserver.
  - `scramble(el, ms=400)`: animates the text nodes of `el` through random glyphs from `'#$%&@01<>/\\|=+*'` and ends on the original text. It sets `aria-label` to the original text for the duration. A second call on the same element cancels the first.
  - CSS classes `.rv`, set on every top-level `section.wrap` and `details.wrap` except `.hero` and `#demoBox`'s section, and `.in`, added when the element is seen.

- [ ] **Step 1: Failing check.** On the demo page, scroll `#famBox` into view, wait 1.5 s, and evaluate `[...document.querySelectorAll('.rv.in')].length`.
  Expected: `0`, because nothing has these classes yet.
- [ ] **Step 2: Implement.**
  - **CSS for `.rv`:**
    - the border is drawn from the corners using `::before`/`::after` with `transform: scaleX/scaleY` (transform only);
    - the children start `opacity:0; transform:translateY(12px)`;
    - `.rv.in` runs the transitions over about 600 ms, with children staggered by `--i`.
  - **CSS for bars:** `.rv:not(.in) .bar i{width:0!important}`, so the existing `.bar i` width transition fills them on reveal.
  - **JS:**
    - on load, tag the sections; with `STILL`, add `.in` at once;
    - `onSeen` adds `.in` and runs `scramble` on the section's `h2` or `summary` heading;
    - sections already in view at load reveal in sequence, 120 ms apart.
- [ ] **Step 3: Passing check.**
  - At load: every visible `.rv` near the top gets `.in` within 1 s.
  - Scrolling to the bottom puts every visible `.rv` in `.in`.
  - Each `h2.textContent` equals its value before the reveal. For the Fake shell title, `querySelector('#panel h2 span')` still exists.
  - A section hidden at load and shown later (set `famBox.hidden=false` in demo if needed) is revealed when scrolled to.
  - Reduced-motion headless screenshot: every section is fully visible and the bars are full.
- [ ] **Step 4: Run** `cd brain && go vet ./... && go test ./...`. Expected: ok.
- [ ] **Step 5: Commit** "Reveal sections and decode their titles as they scroll into view".

### Task 2: Family graphs that build, pulse and react

**Files:** Modify `brain/public/index.html` (`famSVG`, `drawFamilies`, CSS `.fam`).

**Interfaces:**
- Consumes: `onSeen`.
- Produces:
  - `famSVG` emits SVG groups:
    - `<g class="fh">` for the hexagon;
    - `<g class="ft" data-k="i">` for trait `i` with its spoke line;
    - `<g class="fm" data-k="i">` for each member with its line. The member's line has `pathLength="1"` and is drawn from its trait to the member.
  - `BUILT`: a `Set` of family names already built in this page load.
  - `famPulse()`: sends one pulse in one visible card.

- [ ] **Step 1: Failing check.** On the demo page, scroll to `#famBox`, wait 3 s, and evaluate `document.querySelectorAll('.fam svg .fm').length`.
  Expected: `0`, because the groups don't exist yet.
- [ ] **Step 2: Implement.**
  - **Build.** When a `.fam` card is seen and its name is not in `BUILT`:
    - hexagon: scale from 0 to 1 (200 ms);
    - traits: fade and scale in, staggered 80 ms;
    - members: each line draws with `stroke-dashoffset` 1→0, then its dot pops in, staggered so the whole build ends within about 1.5 s.
    
    Then add the name to `BUILT`. A redraw of a built family shows it final at once.
  - **Pulse.**
    - Every 3.5 s, if not `STILL` and not `document.hidden`, pick one card in view; track visibility with the same observer.
    - Animate a small glowing circle with WAAPI `transform: translate()`: from the centre to a trait, then along a member's line to the member, about 900 ms.
    - Remove the circle when it finishes.
  - **Hover.**
    - Hovering or focusing a `.fm` adds `.hl` to it, its line and its trait.
    - The svg gets `.dim`, which drops the others to 25 % opacity.
    - The member's existing `<title>` stays as it is.
- [ ] **Step 3: Passing check.**
  - After scrolling to families, every card's `.fm` count equals `min(members, 28)`.
  - Over 8 s at least one `circle.fpulse` appears, and `document.querySelectorAll('.fpulse').length` is `≤ 1` 2 s after each one ends.
  - Triggering a state redraw (in demo, call the redraw path, or wait for a demo tick) does not replay the build: no running animation targets a `.fm` 100 ms after the redraw.
  - Hovering a member: `svg.dim` exists and 1 `.fm.hl`.
  - Reduced-motion screenshot: the graphs are complete and no pulse circles appear.
- [ ] **Step 4: Run** the Go tests. Expected: ok.
- [ ] **Step 5: Commit** "Build botnet family graphs on sight, pulse them and light up a member on hover".

### Task 3: Ambient layer, number glitch, ban wave, boss glitch, boot line

**Files:** Modify `brain/public/index.html` (CSS, `countTo`, `fx`, the toast function, `boot`).

**Interfaces:**
- Consumes: `STILL`.
- Produces:
  - `#sweep`: a fixed element, `pointer-events:none`, `z-index` just above the page and below `#boot`.
  - `banWave()`: throttled to once per 10 s.
  - `bossGlitch()`.

- [ ] **Step 1: Failing check.** Evaluate `[!!document.getElementById('sweep'), typeof banWave]`.
  Expected: `[false,'undefined']`.
- [ ] **Step 2: Implement.**
  - **Sweep.** A 120 px soft cyan band crosses the screen top to bottom with `transform: translateY` over 2.2 s, every 9 s, using a CSS animation with a long idle part.
  - **Card corners.** On hover, `.box` and `.fam` corners brighten with a neon box-shadow on the corner pseudo-elements.
  - **Titles.** `h2` gets a subtle neon `text-shadow`.
  - **Number glitch.** In `countTo`, when the value changes and not `STILL`, add `.gl` to `el` for 300 ms (chromatic offset with `text-shadow`, 2 px jitter).
  - **Ban wave.** In `fx(stage)`, for `stage===3`, call `banWave()` (a red horizontal gradient band crossing the page over 700 ms, `transform` only) in addition to the existing unlock-gated alarm and glitch.
  - **Boss glitch.** In the toast function, for `t.kind==='boss'`, call `bossGlitch()`: the existing `body.hit` class for 500 ms, regardless of the glitch unlock.
  - **Boot.** In `boot()`, insert `['> linking botnet nodes ........... ','','[ OK ]','ok']` before the scanning line. When the boot fades, show a neon grid (CSS background on `#boot` via `.grid`) that fades out with it.
  - With `STILL`, none of these run: `#sweep` has `display:none`, and `banWave`/`bossGlitch` return at once.
- [ ] **Step 3: Passing check.**
  - `#sweep` exists and `getAnimations()` on it has length 1.
  - Calling `banWave()` 5 times in a row creates 1 wave element, and it is gone after 1 s.
  - `bossGlitch()` adds `body.hit` and removes it within 600 ms.
  - Clearing sessionStorage and reloading shows the boot with the "linking botnet nodes" line.
  - Changing a hero number (demo tick) adds `.gl`, then removes it.
  - Reduced-motion screenshot: no sweep is visible.
- [ ] **Step 4: Run** the Go tests. Expected: ok.
- [ ] **Step 5: Commit** "Add the ambient sweep, number glitch, ban wave, boss glitch and node-linking boot line".

### Task 4: Docs and full pass

**Files:** Modify `README.md` (the dashboard paragraph), and `docs/images/dashboard-globe.png` only if the hero looks different.

- [ ] **Step 1: README.** Add one sentence: the dashboard reveals sections as you scroll, builds the family graphs and reacts to bans and bosses, and all motion is off with the system's reduce-motion setting.
- [ ] **Step 2: Rest check.**
  - Open the private demo, scroll to the bottom and wait 10 s, then evaluate `document.getAnimations().length`.
    Expected: ≤ 4 (sweep, cursor blink, at most one pulse, logo glitch).
  - After another 60 s, `document.querySelectorAll('.fpulse,.wave').length` is ≤ 1.
- [ ] **Step 3: Visual pass.**
  - Screenshots at 1280 and 375 px, private and `#public`.
  - No horizontal scroll at 375 px, and no console errors.
- [ ] **Step 4: Run** `cd brain && go vet ./... && go test ./...`, `cd lures && go test ./...`, `python3 -m unittest discover -s scripts -p 'test_*.py'`.
  Expected: all ok.
- [ ] **Step 5: Commit** "Document the console motion".
