package main

// The lab's private API: the page (public/lab.html) reads and answers here.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const labBodyMax = 16 << 10

// labView is what the page shows. The shapes stay out, and so does what the
// built-in rules think: that comes only with the answer to a verdict.
func (b *brain) labView() map[string]any {
	type find struct {
		*labFind
		Shapes   any        `json:"shapes,omitempty"` // hides the field of labFind
		NearName string     `json:"nearName,omitempty"`
		Diff     []labLine  `json:"diff,omitempty"`
		Encoded  []int      `json:"encoded"`
		Decoded  []labLayer `json:"decoded"`
	}
	finds := []find{}
	for _, f := range b.lab.Finds {
		if f.enc == nil {
			f.enc = labEncodedSteps(f.Steps)
		}
		v := find{labFind: f, Encoded: f.enc, Decoded: labLayers(f.Steps, f.Decoded)}
		if st := b.labStrainByID(f.Near); st != nil {
			v.NearName, v.Diff = st.Name, b.labCompare(f, st)
		}
		finds = append(finds, v)
	}
	strains := []any{}
	for _, st := range b.lab.Strains {
		strains = append(strains, labCard(st))
	}
	links := b.lab.Links
	if links == nil {
		links = []labLink{}
	}
	return map[string]any{"links": links, "ties": b.labTies(), "groups": b.labGroups(), "finds": finds, "strains": strains, "techs": labTechs, "xp": b.lab.XP,
		"dropped": b.lab.Dropped[time.Now().UTC().Format("2006-01-02")], "broken": b.labBroken}
}

func labCard(st *labStrain) any {
	if st.enc == nil {
		st.enc = labEncodedSteps(st.Steps)
	}
	return struct {
		*labStrain
		Shapes  any        `json:"shapes,omitempty"`
		XPDay   any        `json:"xpDay,omitempty"`
		Encoded []int      `json:"encoded"`
		Decoded []labLayer `json:"decoded"`
	}{labStrain: st, Encoded: st.enc, Decoded: labLayers(st.Steps, st.Decoded)}
}

func (b *brain) labRoutes(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc) {
	say := func(w http.ResponseWriter, code int, j []byte) {
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(code)
		w.Write(j)
	}
	fail := func(w http.ResponseWriter, code int, why string) {
		j, _ := json.Marshal(map[string]string{"error": why})
		say(w, code, j)
	}
	type body struct {
		ID, Verdict, Name, Note, Source string
		A, B, Frag                      string
		Tags, Chain                     []string
		Step                            int
		Preview                         bool
	}
	// do is called without b.mu
	postFree := func(do func(ctx context.Context, q body) (any, error)) http.HandlerFunc {
		return auth(func(w http.ResponseWriter, r *http.Request) {
			// a custom header: a page on another site cannot send it without a CORS preflight we never answer
			if r.Method != http.MethodPost || r.Header.Get("X-Atlas") != "1" {
				fail(w, http.StatusMethodNotAllowed, "use POST from the dashboard")
				return
			}
			raw, _ := io.ReadAll(io.LimitReader(r.Body, labBodyMax+1))
			var q body
			if len(raw) > labBodyMax || json.Unmarshal(raw, &q) != nil {
				fail(w, http.StatusBadRequest, "that is too long, or not readable")
				return
			}
			out, err := do(r.Context(), q)
			j, _ := json.Marshal(out)
			switch {
			case errors.Is(err, errLabGone):
				fail(w, http.StatusConflict, err.Error())
			case err != nil:
				fail(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), errLabInput.Error()+": "))
			default:
				say(w, http.StatusOK, j)
				b.mu.Lock()
				b.labSave() // the operator's own work: not left waiting for the next save
				b.mu.Unlock()
			}
		})
	}
	post := func(do func(q body) (any, error)) http.HandlerFunc {
		return postFree(func(_ context.Context, q body) (any, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			out, err := do(q)
			j, _ := json.Marshal(out) // while nothing can change it
			return json.RawMessage(j), err
		})
	}
	mux.HandleFunc("/api/lab", auth(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		j, _ := json.Marshal(b.labView())
		b.mu.Unlock()
		say(w, http.StatusOK, j)
	}))
	mux.HandleFunc("/api/lab/verdict", post(func(q body) (any, error) {
		st, rules, err := b.labVerdict(q.ID, q.Verdict, q.Tags, q.Name, q.Note, q.Source)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"rules": rules}
		if st != nil {
			out["strain"] = labCard(st)
		}
		return out, nil
	}))
	mux.HandleFunc("/api/lab/pair", post(func(q body) (any, error) {
		p, o := b.labPieceOf(q.A), b.labPieceOf(q.B)
		if p == nil || o == nil {
			return nil, errLabGone
		}
		return map[string]any{"sides": []*labPiece{p, o}}, nil
	}))
	mux.HandleFunc("/api/lab/trace", postFree(func(ctx context.Context, q body) (any, error) { return b.labTrace(ctx, q.A, q.B, q.Frag) }))
	mux.HandleFunc("/api/lab/group", post(func(q body) (any, error) {
		return map[string]bool{"ok": true}, b.labNameGroup(q.ID, q.Name)
	}))
	mux.HandleFunc("/api/lab/decode", post(func(q body) (any, error) {
		return b.labDecode(q.ID, q.Step, q.Chain, q.Preview)
	}))
	mux.HandleFunc("/api/lab/strain", post(func(q body) (any, error) {
		return map[string]bool{"ok": true}, b.labEdit(q.ID, q.Name, q.Note, q.Source)
	}))
}
