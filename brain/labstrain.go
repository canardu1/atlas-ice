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
	labMatch    = 0.6
	labIPsMax   = 500
	labFormsMax = 20  // specimens a strain is recognised by
	labMarksMax = 100 // and what else gives it away
	labNameMax  = 60
	labNoteMax  = 4000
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

// labShare is how much of a set of shapes a visit repeats, 0 when that means
// nothing: most of them must be there, one of them specific enough, or all of
// them when none is.
func labShare(set []string, has map[string]bool) float64 {
	n, strong, any := 0, false, false
	for _, s := range set {
		any = any || labStrong(s)
		if has[s] {
			n++
			strong = strong || labStrong(s)
		}
	}
	share := float64(n) / float64(max(1, len(set)))
	if strong && share >= labMatch || !any && share == 1 {
		return share
	}
	return 0
}

// labStrainOf finds the strain a visit belongs to. The best match wins, then the
// older strain.
func (b *brain) labStrainOf(has map[string]bool) *labStrain {
	var best *labStrain
	top := 0.0
	for _, st := range b.lab.Strains {
		for _, set := range st.Shapes {
			if share := labShare(set, has); share > top {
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
	if day := at.UTC().Format("2006-01-02"); st.told < day { // once a day
		st.told = day
		b.labToast(st.Name+" is back", "Caught again on "+trap+", "+plural(st.IPCount, "address", "addresses")+" so far")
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
func (b *brain) labToast(title, text string) {
	fanout(b.clients, "toast", map[string]any{"kind": "lab", "title": title, "text": text})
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

// labTake removes finds from the queue and returns them, the oldest first.
func (b *brain) labTake(ids []string) ([]*labFind, error) {
	var out []*labFind
	b.lab.Finds = slices.DeleteFunc(slices.Clone(b.lab.Finds), func(f *labFind) bool {
		if !slices.Contains(ids, f.ID) {
			return false
		}
		out = append(out, f)
		return true
	})
	if len(out) == 0 {
		return nil, errLabGone
	}
	slices.SortStableFunc(out, func(x, y *labFind) int { return strings.Compare(x.T, y.T) })
	return out, nil
}

// labName turns finds into a named strain, or adds them to the strain into.
func (b *brain) labName(ids []string, name, into string) (*labStrain, error) {
	if !slices.ContainsFunc(b.lab.Finds, func(f *labFind) bool { return slices.Contains(ids, f.ID) }) {
		return nil, errLabGone
	}
	st := b.labStrainByID(into)
	if into != "" && st == nil {
		return nil, errLabGone
	}
	if st == nil {
		var err error
		if name, _, _, err = labClean(name, "", ""); err != nil {
			return nil, err
		}
		if err = b.labNameFree(name, ""); err != nil {
			return nil, err
		}
	}
	finds, err := b.labTake(ids)
	if err != nil {
		return nil, err
	}
	b.labUndone = nil
	if st == nil {
		h := fnv.New64a()
		fmt.Fprintf(h, "strain|%s|%s", finds[0].ID, name)
		st = &labStrain{ID: fmt.Sprintf("%016x", h.Sum64()), Name: name, First: finds[0].T, Traps: map[string]int{}}
		b.lab.Strains = append(b.lab.Strains, st)
	} else {
		st.Hosts, st.Marks = labMeet(st.Hosts, st.brief().Hosts), append(st.Marks, st.brief().marks...)
		st.Variants += len(finds)
	}
	for _, f := range finds {
		at, _ := time.Parse(time.RFC3339, f.T)
		st.meet(f.Trap, f.IP, at)
		for _, ip := range f.IPs {
			last, _ := time.Parse(time.RFC3339, f.Last)
			st.meet(f.Trap, ip, last)
		}
		st.Seen += f.Seen
		st.Last = max(st.Last, f.Last)
		st.Hosts, st.Marks = labMeet(st.Hosts, f.brief().Hosts), append(st.Marks, f.brief().marks...)
		st.Seq = nil
		for _, t := range f.brief().Tags {
			if t != "" {
				st.Seq = append(st.Seq, t)
			}
		}
		st.Steps, st.Decoded, st.enc, st.said = f.Steps, f.Decoded, nil, nil
		if st.Shapes = append(st.Shapes, f.Shapes); len(st.Shapes) > labFormsMax {
			st.Shapes = slices.Delete(st.Shapes, 1, 2) // the first specimen stays
		}
		b.labMoved(f.ID, st.ID)
	}
	slices.Sort(st.Marks)
	if st.Marks = slices.Compact(st.Marks); len(st.Marks) > labMarksMax {
		st.Marks = st.Marks[:labMarksMax]
	}
	b.labScore()
	b.labChanged()
	return st, nil
}

// labDismissed is what the last dismissal took away, for as long as the brain runs.
type labDismissed struct {
	finds []*labFind
	links []labLink
}

// labDismiss drops finds nobody cares about. Their shapes stay known: they do
// not come back.
func (b *brain) labDismiss(ids []string) error {
	links := slices.Clone(b.lab.Links)
	finds, err := b.labTake(ids)
	if err != nil {
		return err
	}
	b.labUndone = &labDismissed{finds, links}
	for _, f := range finds {
		b.labMoved(f.ID, "")
	}
	b.labChanged()
	return nil
}

func (b *brain) labUndo() error {
	u := b.labUndone
	if u == nil {
		return errLabGone
	}
	b.labUndone = nil
	b.lab.Finds = append(b.lab.Finds, u.finds...)
	slices.SortStableFunc(b.lab.Finds, func(x, y *labFind) int { return strings.Compare(x.T, y.T) })
	here := func(id string) bool {
		return b.labStrainByID(id) != nil || slices.ContainsFunc(b.lab.Finds, func(f *labFind) bool { return f.ID == id })
	}
	for _, l := range u.links {
		if !b.labLinked(l.A, l.B) && here(l.A) && here(l.B) {
			b.lab.Links = append(b.lab.Links, l)
		}
	}
	b.labChanged()
	return nil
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
