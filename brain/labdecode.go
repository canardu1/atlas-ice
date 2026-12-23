package main

// Decode: scripts often travel wrapped in base64, hex or gzip. The operator
// picks a tool and one layer comes off. The text is only converted, never run,
// and lab.json keeps the chain of tools, not the result.

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	labPeelMax   = 64 << 10 // what one layer may grow to: a gzip bomb stops here
	labLayersMax = 8
)

var (
	errLabPeel = errors.New("does not open this")

	reLabB64Run = regexp.MustCompile(`[A-Za-z0-9+/]{8,}`)
	reLabHexRun = regexp.MustCompile(`(?:[0-9a-fA-F]{2}){6,}`)
	reLabHexEsc = regexp.MustCompile(`(?i)\\x([0-9a-f]{2})`)
	reLabURLEsc = regexp.MustCompile(`%([0-9a-fA-F]{2})`)
	reLabB64ish = regexp.MustCompile(`[A-Za-z0-9+/]{24,}`)
	reLabCoded  = regexp.MustCompile(`(?i)(?:\\x[0-9a-f]{2}){6}|(?:%[0-9a-f]{2}){4}`)
	reLabCue    = regexp.MustCompile(`(?i)\bbase(?:64|32)\s+(?:-d|--decode)|\bxxd\s+-r|\bopenssl\s+(?:enc|base64)\b`)
)

func labLongest(re *regexp.Regexp, in []byte) []byte {
	var top []byte
	for _, m := range re.FindAll(in, -1) {
		if len(m) > len(top) {
			top = m
		}
	}
	return top
}

// labUnescape turns every escape re finds into its byte.
func labUnescape(re *regexp.Regexp, in []byte) []byte {
	return re.ReplaceAllFunc(in, func(m []byte) []byte {
		out, _ := hex.DecodeString(string(m[len(m)-2:]))
		return out
	})
}

// labPeel takes one layer off. Base64 and hex open the longest run they find:
// the rest of the line is the command that would have decoded it.
func labPeel(in []byte, how string) ([]byte, error) {
	var out []byte
	switch how {
	case "base64":
		run := labLongest(reLabB64Run, in)
		if len(run)%4 == 1 { // cut short in the log
			run = run[:len(run)-1]
		}
		out, _ = base64.RawStdEncoding.DecodeString(string(run))
	case "hex":
		if reLabHexEsc.Match(in) {
			from, to := reLabHexEsc.FindIndex(in)[0], 0
			for _, m := range reLabHexEsc.FindAllIndex(in, -1) {
				to = m[1]
			}
			out = labUnescape(reLabHexEsc, in[from:to])
		} else {
			run := labLongest(reLabHexRun, in)
			out = make([]byte, hex.DecodedLen(len(run)))
			hex.Decode(out, run)
		}
	case "url":
		if reLabURLEsc.Match(in) {
			out = labUnescape(reLabURLEsc, in)
		}
	case "gzip":
		z, err := gzip.NewReader(bytes.NewReader(in))
		if err != nil {
			return nil, errLabPeel
		}
		out, _ = io.ReadAll(io.LimitReader(z, labPeelMax)) // cut short: what came out still counts
	default:
		key, ok := strings.CutPrefix(how, "xor:")
		n, err := strconv.Atoi(key)
		if !ok || err != nil || n < 1 || n > 255 || strconv.Itoa(n) != key {
			return nil, errLabPeel
		}
		out = bytes.Clone(in)
		for i := range out {
			out[i] ^= byte(n)
		}
	}
	if len(out) == 0 {
		return nil, errLabPeel
	}
	return out[:min(len(out), labPeelMax)], nil
}

func labPeelAll(text string, chain []string) ([]byte, error) {
	if len(chain) > labLayersMax {
		return nil, errLabPeel
	}
	out := []byte(text)
	for _, how := range chain {
		var err error
		if out, err = labPeel(out, how); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// labReadable says bytes are text a person can read.
func labReadable(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ { // a cut may leave half a character at the end
		if r, n := utf8.DecodeLastRune(b); r != utf8.RuneError || n != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	if !utf8.Valid(b) {
		return false
	}
	good, all := 0, 0
	for _, r := range string(b) {
		all++
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsPrint(r) {
			good++
		}
	}
	return good*100 >= all*95
}

// labEncoded says a text hides another one. Looking odd is not enough: keys,
// checksums, random names and long paths do too, and there is nothing in them.
func labEncoded(s string) bool {
	if reLabCoded.MatchString(s) {
		return true
	}
	runs := reLabB64ish.FindAllString(s, 64)
	if len(runs) > 0 && reLabCue.MatchString(s) {
		return true
	}
	for _, run := range runs {
		for _, how := range []string{"hex", "base64"} {
			if b, err := labPeel([]byte(run), how); err == nil && (labReadable(b) || bytes.HasPrefix(b, []byte{0x1f, 0x8b})) {
				return true
			}
		}
	}
	return false
}

// labPeelAuto adds to a text what can be read under it: every encoded run it
// holds, at any depth, and what the given chains open in one of its steps. The
// work is bounded, whatever the text.
func labPeelAuto(text string, chains ...[]string) string {
	const pieces, room = 64, 512 << 10
	type layer struct {
		b    []byte
		deep int
	}
	var out strings.Builder
	out.WriteString(text)
	todo, made, size := []layer{{[]byte(text), 0}}, 0, 0
	add := func(b []byte, deep int) {
		read := labReadable(b)
		if made >= pieces || size >= room || !read && !bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
			return
		}
		made, size = made+1, size+len(b)
		if read {
			out.WriteString("\n" + string(b))
		}
		if deep < labLayersMax {
			todo = append(todo, layer{b, deep})
		}
	}
	if len(chains) > 0 {
		for _, step := range labSteps(text) {
			for _, c := range chains {
				if !labEncoded(step) {
					break
				}
				if b, err := labPeelAll(step, c); err == nil {
					add(b, len(c))
				}
			}
		}
	}
	for ; len(todo) > 0; todo = todo[1:] {
		cur := todo[0]
		open := func(in []byte, how string) {
			if b, err := labPeel(in, how); err == nil {
				add(b, cur.deep+1)
			}
		}
		if bytes.HasPrefix(cur.b, []byte{0x1f, 0x8b}) {
			open(cur.b, "gzip")
			continue
		}
		if reLabHexEsc.Match(cur.b) {
			open(cur.b, "hex")
		}
		if reLabURLEsc.Match(cur.b) {
			open(cur.b, "url")
		}
		for _, run := range reLabB64ish.FindAll(cur.b, 2*pieces) {
			if labEncoded(string(run)) {
				open(run, "hex")
				open(run, "base64")
			}
		}
	}
	return out.String()
}

// ---------- on a find or a strain ----------

// labDecoded is what the operator opened of one step: the tools, in order.
type labDecoded struct {
	Step  int      `json:"step"`
	Chain []string `json:"chain"`

	layer *labLayer // what it says, worked out once: the steps never change
}

// labLayer is the top of a chain, as the page shows it.
type labLayer struct {
	Step  int      `json:"step"`
	Chain []string `json:"chain"`
	Text  string   `json:"text,omitempty"` // passwords masked
	Hex   string   `json:"hex,omitempty"`  // the first bytes of what is not text
	More  bool     `json:"more,omitempty"` // text, with something still encoded in it
}

var (
	reLabPWCmd  = regexp.MustCompile(`(?i)(?:^|[^/\w])(?:/usr/s?bin/)?(?:ch)?passwd\b`)
	reLabPWPipe = regexp.MustCompile(`(?i)\|\s*(?:sudo\s+)?(?:/usr/s?bin/)?(?:ch)?passwd\b`)
)

// labHide masks the passwords of a decoded text. The command that takes them
// may be outside of it: around is the text it came from.
func labHide(text, around string) string {
	lines := labMask(strings.Split(reLabEchoPW.ReplaceAllString(text, `${1}<PASSWORD>${2}`), "\n"))
	if reLabPWCmd.MatchString(around) {
		piped := reLabPWPipe.MatchString(around)
		for i, l := range lines {
			user, pw, pair := strings.Cut(strings.TrimSpace(l), ":")
			switch {
			case strings.TrimSpace(l) == "" || !piped && strings.ContainsAny(strings.TrimSpace(l), " \t"):
			case pair && !strings.ContainsAny(user, " \t"):
				lines[i] = user + ":" + maskPW(pw)
			default:
				lines[i] = maskPW(strings.TrimSpace(l))
			}
		}
	}
	return strings.Join(lines, "\n")
}

func labLayerOf(step string, chain []string) (labLayer, error) {
	raw, err := labPeelAll(step, chain)
	if err != nil {
		return labLayer{}, err
	}
	around := step
	for i := 1; i < len(chain); i++ {
		if b, _ := labPeelAll(step, chain[:i]); labReadable(b) {
			around += "\n" + string(b)
		}
	}
	l := labLayer{Chain: chain}
	if !labReadable(raw) {
		if !reLabPWCmd.MatchString(around) && !bytes.Contains(bytes.ToLower(raw), []byte("passwd")) {
			l.Hex = fmt.Sprintf("% x", raw[:min(len(raw), 96)])
		}
		return l, nil
	}
	text := string(raw)
	l.More = labEncoded(text)
	l.Text = cutChars(labHide(text, around), labTextMax)
	return l, nil
}

// labOpened finds the steps of a find or a strain, and what was decoded of them.
func (b *brain) labOpened(id string) ([]string, *[]labDecoded) {
	for _, f := range b.lab.Finds {
		if f.ID == id {
			return f.Steps, &f.Decoded
		}
	}
	if st := b.labStrainByID(id); st != nil {
		return st.Steps, &st.Decoded
	}
	return nil, nil
}

// labDecode runs a chain on one step and, unless it is a preview, remembers it.
// An empty chain forgets.
func (b *brain) labDecode(id string, step int, chain []string, preview bool) (labLayer, error) {
	steps, dec := b.labOpened(id)
	if dec == nil {
		return labLayer{}, errLabGone
	}
	if step < 0 || step >= len(steps) {
		return labLayer{}, labBad("there is no such step")
	}
	l, err := labLayerOf(steps[step], chain)
	if err != nil {
		return l, err
	}
	l.Step = step
	if !preview {
		*dec = slices.DeleteFunc(slices.Clone(*dec), func(d labDecoded) bool { return d.Step == step })
		if len(chain) > 0 {
			*dec = append(*dec, labDecoded{step, slices.Clone(chain), &l})
		}
		b.labDirty = true
		for _, f := range b.lab.Finds {
			if f.ID == id {
				f.said = nil // there may be more to say now
			}
		}
		if st := b.labStrainByID(id); st != nil {
			st.said = nil
		}
	}
	return l, nil
}

func labLayers(steps []string, dec []labDecoded) []labLayer {
	out := []labLayer{}
	for i := range dec {
		d := &dec[i]
		if d.Step < 0 || d.Step >= len(steps) {
			continue
		}
		if d.layer == nil {
			l, err := labLayerOf(steps[d.Step], d.Chain)
			if err != nil {
				continue
			}
			l.Step = d.Step
			d.layer = &l
		}
		out = append(out, *d.layer)
	}
	return out
}

func labEncodedSteps(steps []string) []int {
	out := []int{}
	for i, s := range steps {
		if labEncoded(s) {
			out = append(out, i)
		}
	}
	return out
}
