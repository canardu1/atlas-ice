package main

// Time-lapse: up to the last 7 days of attacks that have a position, replayed on the globe.
// Kept in its own file (timelapse.json) so state.json stays small.

import (
	"math"
	"path/filepath"
	"time"
)

const tlKeep = 7 * 24 * time.Hour
const tlMax = 40000

// one point: unix seconds, latitude, longitude, stage
type tlPoint [4]float64

func (b *brain) tlRecord(ev Event) {
	if ev.Lat == nil || ev.Lon == nil {
		return
	}
	r := func(x float64) float64 { return math.Round(x*10) / 10 }
	b.tl = append(b.tl, tlPoint{float64(time.Now().Unix()), r(*ev.Lat), r(*ev.Lon), float64(ev.Stage)})
	if len(b.tl) > tlMax {
		b.tl = b.tl[len(b.tl)-tlMax:]
	}
}

func (b *brain) tlTrim() {
	cut := float64(time.Now().Add(-tlKeep).Unix())
	i := 0
	for i < len(b.tl) && b.tl[i][0] < cut {
		i++
	}
	b.tl = b.tl[i:]
}

func (b *brain) tlView() map[string]any {
	b.tlTrim()
	now := time.Now().Unix()
	from := now - int64(tlKeep.Seconds())
	if len(b.tl) > 0 && int64(b.tl[0][0]) > from {
		from = int64(b.tl[0][0]) // start at the first attack: a young node has only hours of data
	}
	return map[string]any{"from": from, "to": now, "events": b.tl,
		"home": map[string]any{"lat": b.cfg.HomeLat, "lon": b.cfg.HomeLon, "name": b.cfg.NodeName}}
}

func (b *brain) tlLoad() { readJSON(filepath.Join(b.cfg.DataDir, "timelapse.json"), &b.tl) }
func (b *brain) tlSave() { b.tlTrim(); writeJSON(filepath.Join(b.cfg.DataDir, "timelapse.json"), b.tl) }
