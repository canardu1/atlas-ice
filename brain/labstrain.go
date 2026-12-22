package main

// The lab's catalog: what the operator named, and how it is recognised.

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	labStudyXP    = 20
	labSightingXP = 60 // once a day per strain
	labMatch      = 0.6
	labIPsMax     = 500
	labFormsMax   = 20 // specimens a strain is recognised by
	labNameMax    = 60
	labNoteMax    = 4000
)

var (
	errLabGone  = errors.New("already closed, maybe in another tab")
	errLabInput = errors.New("incomplete")
)

func labBad(why string) error { return fmt.Errorf("%w: %s", errLabInput, why) }

func (b *brain) labStrainByID(id string) *labStrain {
	for _, st := range b.lab.Strains {
		if st.ID == id {
			return st
		}
	}
	return nil
}

// ---------- recognising ----------

// labStrainOf finds the strain a visit belongs to: most of the shapes of one of
// its specimens are there, and one of them is specific enough to mean something.
// The best match wins, then the older strain.
func (b *brain) labStrainOf(has map[string]bool) *labStrain {
	var best *labStrain
	top := 0.0
	for _, st := range b.lab.Strains {
		for _, set := range st.Shapes {
			n, strong, any := 0, false, false
			for _, s := range set {
				any = any || labStrong(s)
				if has[s] {
					n++
					strong = strong || labStrong(s)
				}
			}
			share := float64(n) / float64(max(1, len(set)))
			if (strong && share >= labMatch || !any && share == 1) && share > top {
				best, top = st, share
			}
		}
	}
	return best
}

// labLike finds the strain with a command close to this one, but not the same.
func (b *brain) labLike(shape string) *labStrain {
	tok := b.labTok(shape)
	var best *labStrain
	top := 0.0
	for _, st := range b.lab.Strains {
		for _, set := range st.Shapes {
			for _, s := range set {
				if !labStrong(s) {
					continue
				}
				if x := labSim(tok, b.labTok(s)); x >= labNear && x > top {
					best, top = st, x
				}
			}
		}
	}
	return best
}

func (st *labStrain) meet(trap, ip string, at time.Time) {
	st.Last = max(st.Last, at.UTC().Format(time.RFC3339))
	st.Traps[trap]++
	if !slices.Contains(st.IPs, ip) {
		st.IPCount++
		if st.IPs = append(st.IPs, ip); len(st.IPs) > labIPsMax {
			st.IPs = slices.Delete(st.IPs, 0, 1)
		}
	}
}

// labSighting books a named strain that came back.
func (b *brain) labSighting(st *labStrain, trap, ip string, at time.Time) {
	st.meet(trap, ip, at)
	st.Seen++
	day, xp := at.UTC().Format("2006-01-02"), 0
	if st.XPDay < day {
		st.XPDay, xp = day, labSightingXP
		b.labToast(st.Name+" is back", "Caught again on "+trap+", "+plural(st.IPCount, "address", "addresses")+" so far", xp)
		b.lab.XP += xp
		b.addXP("lab", xp)
	}
	b.labScore()
	b.labChanged()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// labToast speaks to the dashboard alone: toast() reaches the public page too.
func (b *brain) labToast(title, text string, xp int) {
	fanout(b.clients, "toast", map[string]any{"kind": "lab", "title": title, "text": text, "xp": xp})
}

// labScore updates what the achievements count.
func (b *brain) labScore() {
	g := b.game()
	g.LabStrains = max(g.LabStrains, len(b.lab.Strains))
	for _, st := range b.lab.Strains {
		g.LabIPs = max(g.LabIPs, st.IPCount)
		g.LabTraps = max(g.LabTraps, len(st.Traps))
	}
	b.checkAchievements()
}

// ---------- the operator's word ----------

func labClean(name, note, source string) (string, string, string, error) {
	name, note, source = strings.Join(strings.Fields(name), " "), strings.TrimSpace(note), strings.TrimSpace(source)
	if utf8.RuneCountInString(name) > labNameMax {
		return "", "", "", labBad(fmt.Sprintf("the name is longer than %d characters", labNameMax))
	}
	if utf8.RuneCountInString(note) > labNoteMax {
		return "", "", "", labBad(fmt.Sprintf("the notes are longer than %d characters", labNoteMax))
	}
	if source != "" {
		u, err := url.Parse(source)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(source) > 500 {
			return "", "", "", labBad("the source must be a web link")
		}
	}
	return name, note, source, nil
}

func (b *brain) labNameFree(name, but string) error {
	if name == "" {
		return labBad("give it a name")
	}
	for _, st := range b.lab.Strains {
		if st.ID != but && strings.EqualFold(st.Name, name) {
			return labBad("another strain has this name")
		}
	}
	return nil
}

// labVerdict closes a find. It returns the strain (nil for noise) and what the
// built-in rules make of each step, which nobody sees before answering.
func (b *brain) labVerdict(id, verdict string, tags []string, name, note, source string) (*labStrain, []string, error) {
	i := slices.IndexFunc(b.lab.Finds, func(f *labFind) bool { return f.ID == id })
	if i < 0 {
		return nil, nil, errLabGone
	}
	f := b.lab.Finds[i]
	at, _ := time.Parse(time.RFC3339, f.T)
	var st *labStrain
	switch verdict {
	case "noise":
	case "new", "variant":
		if len(tags) != len(f.Steps) {
			return nil, nil, labBad("tag every step")
		}
		for _, t := range tags {
			if !slices.ContainsFunc(labTechs, func(x labTech) bool { return x.ID == t }) {
				return nil, nil, labBad("tag every step")
			}
		}
		name, note, source, err := labClean(name, note, source)
		if err != nil {
			return nil, nil, err
		}
		if verdict == "variant" {
			if st = b.labStrainByID(f.Near); st == nil {
				return nil, nil, labBad("there is no strain close to it")
			}
			st.Variants++
			if note != "" {
				st.Note = strings.TrimSpace(st.Note + "\n\n" + note)
			}
		} else {
			if err := b.labNameFree(name, ""); err != nil {
				return nil, nil, err
			}
			h := fnv.New64a()
			fmt.Fprintf(h, "strain|%s|%s", f.ID, name)
			st = &labStrain{ID: fmt.Sprintf("%016x", h.Sum64()), Name: name, Note: note, Source: source, First: f.T, Traps: map[string]int{}}
			b.lab.Strains = append(b.lab.Strains, st)
		}
		st.meet(f.Trap, f.IP, at)
		st.Seq, st.Steps, st.Decoded, st.enc = slices.Clone(tags), f.Steps, f.Decoded, nil
		if st.Shapes = append(st.Shapes, f.Shapes); len(st.Shapes) > labFormsMax {
			st.Shapes = slices.Delete(st.Shapes, 1, 2) // the first specimen stays
		}
	default:
		return nil, nil, labBad("choose a verdict")
	}
	b.lab.Finds = slices.Delete(b.lab.Finds, i, i+1)
	rules := make([]string, len(f.Steps))
	for i, s := range f.Steps {
		rules[i] = labRule(s)
	}
	if st != nil {
		b.lab.XP += labStudyXP
		b.addXP("lab", labStudyXP)
		b.labScore()
		b.labMoved(f.ID, st.ID)
	} else {
		b.labMoved(f.ID, "")
	}
	b.labChanged()
	return st, rules, nil
}

// labEdit corrects a card of the catalog.
func (b *brain) labEdit(id, name, note, source string) error {
	st := b.labStrainByID(id)
	if st == nil {
		return errLabGone
	}
	name, note, source, err := labClean(name, note, source)
	if err != nil {
		return err
	}
	if err := b.labNameFree(name, id); err != nil {
		return err
	}
	st.Name, st.Note, st.Source = name, note, source
	b.labChanged()
	return nil
}
