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
	"io"
	"regexp"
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
	reLabCoded  = regexp.MustCompile(`(?i)(?:\\x[0-9a-f]{2}){6}|(?:%[0-9a-f]{2}){4}|\b[0-9a-f]{32,}\b`)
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

// labEncoded says a text looks like it hides another one.
func labEncoded(s string) bool {
	if reLabCoded.MatchString(s) {
		return true
	}
	for _, m := range reLabB64ish.FindAllString(s, -1) {
		if strings.ContainsAny(m, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(m, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
			return true
		}
	}
	return false
}

// labPeelAuto adds to a text what can be read under it without anyone's help.
func labPeelAuto(text string) string {
	out, cur := text, []byte(text)
	for range 3 {
		var next []byte
		for _, how := range []string{"gzip", "hex", "base64"} {
			if how != "gzip" && !labEncoded(string(cur)) {
				break
			}
			b, err := labPeel(cur, how)
			if err == nil && (labReadable(b) || bytes.HasPrefix(b, []byte{0x1f, 0x8b})) {
				next = b
				break
			}
		}
		if next == nil {
			break
		}
		if cur = next; labReadable(cur) {
			out += "\n" + string(cur)
		}
	}
	return out
}
