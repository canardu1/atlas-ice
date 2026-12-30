package main

// The lab's own file, and its first fill from the logs still on disk.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	labReadMax = 64 << 20 // log text read at once
	labLineMax = 4 << 20
)

func (b *brain) labFile() string { return filepath.Join(b.cfg.DataDir, "lab.json") }

// labLoad reads lab.json. A broken one is set aside, never overwritten: it holds
// the operator's own work.
func (b *brain) labLoad() {
	raw, err := os.ReadFile(b.labFile())
	if err == nil {
		err = json.Unmarshal(raw, &b.lab)
	}
	if err != nil && !os.IsNotExist(err) {
		aside := fmt.Sprintf("%s.broken-%d", b.labFile(), time.Now().Unix())
		os.Rename(b.labFile(), aside)
		log.Printf("lab: lab.json is broken (%v), kept as %s", err, filepath.Base(aside))
		b.lab, b.labBroken = labState{}, true
	}
	b.lab.init()
}

func (b *brain) labSave() {
	if b.labDirty {
		b.labDirty = false
		writeJSON(b.labFile(), b.lab)
	}
}

// labBackfill reads the logs once: when there is no lab.json yet to fill the lab,
// and when an older version wrote it to count who came back with what is waiting.
// Finds carry the date of the event; no notices.
func (b *brain) labBackfill(shellLog, luresLog string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := fileExists(b.labFile())
	if b.labBroken || old && b.lab.Counted {
		return
	}
	if old {
		open := b.labOpen
		b.labOpen, b.labRecount, b.labMemo = nil, true, map[string]labClosest{}
		defer func() { b.labOpen, b.labRecount, b.labMemo = open, false, nil }()
	}
	b.lab.Counted = true
	type seen struct {
		at             time.Time
		trap, ip, text string
	}
	var all []seen
	labEachLog(shellLog, luresLog, func(at time.Time, trap, ip, text string) { all = append(all, seen{at, trap, ip, text}) })
	sort.SliceStable(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	for i, e := range all {
		if i%50 == 0 {
			b.labTick(e.at)
		}
		if !b.brkWasTest(e.ip, e.at) {
			b.labSee(e.at, e.trap, e.ip, e.text)
		}
	}
	b.labTick(time.Now().Add(labQuiet))
	b.labDirty = true
	_ = os.MkdirAll(b.cfg.DataDir, 0o750)
	b.labSave()
	log.Printf("lab: %d finds from %d logged commands", len(b.lab.Finds), len(all))
}

// labEachLog hands over everything attackers typed that is still in the logs.
func labEachLog(shellLog, luresLog string, see func(at time.Time, trap, ip, text string)) {
	room := int64(labReadMax)
	each := func(path string, line func([]byte)) {
		if path == "" {
			return
		}
		files, _ := filepath.Glob(path + "*")
		sort.Slice(files, func(i, j int) bool {
			return len(files[i]) < len(files[j]) || len(files[i]) == len(files[j]) && files[i] < files[j]
		})
		for _, f := range files { // the newest first, should they not all fit
			room = labReadLog(f, room, line)
		}
	}
	each(shellLog, func(l []byte) {
		var j struct {
			Event struct{ DateTime, Protocol, SourceIp, Command string } `json:"event"`
		}
		if json.Unmarshal(l, &j) != nil || (j.Event.Protocol != "SSH" && j.Event.Protocol != "TELNET") || j.Event.Command == "" {
			return
		}
		if at, err := time.Parse(time.RFC3339, j.Event.DateTime); err == nil {
			see(at, strings.ToLower(j.Event.Protocol), clean(j.Event.SourceIp), j.Event.Command)
		}
	})
	each(luresLog, func(l []byte) {
		var e struct{ T, Trap, IP, Action, Detail string }
		if json.Unmarshal(l, &e) != nil || e.Trap == "miss" || e.Action == "first" {
			return
		}
		if at, err := time.Parse(time.RFC3339, e.T); err == nil {
			see(at, e.Trap, clean(e.IP), labLure(e.Trap, e.Action, e.Detail))
		}
	})
}

// labReadLog hands every line of a log, compressed or not, to line, and returns
// how much may still be read.
func labReadLog(path string, room int64, line func([]byte)) int64 {
	f, err := os.Open(path)
	if err != nil || room <= 0 {
		return room
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return room
		}
		r = z
	}
	lim := &io.LimitedReader{R: r, N: room}
	br := bufio.NewReaderSize(lim, 64<<10)
	var buf []byte
	for skip := false; ; {
		part, err := br.ReadSlice('\n')
		if skip = skip || len(buf)+len(part) > labLineMax; skip {
			buf = buf[:0] // too long to be one of ours: the next lines still count
		} else {
			buf = append(buf, part...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if l := bytes.TrimRight(buf, "\r\n"); len(l) > 0 {
			line(threadClean(l))
		}
		buf, skip = buf[:0], false
		if err != nil {
			return lim.N
		}
	}
}
