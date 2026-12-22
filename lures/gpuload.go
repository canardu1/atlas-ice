package main

// Now and then somebody in the office uses the GPUs: for some minutes a model
// is in memory. /api/ps here and nvidia-smi in the fake shell are two
// processes, so both work it out from the clock: the same function is in
// gpuload.go of the Beelzebub patches, and both tests pin the same moments.

import (
	"encoding/json"
	"hash/fnv"
	"strconv"
	"sync"
	"time"
)

const (
	gpuModel     = "qwen2.5-coder:32b"
	gpuUsedMiB   = 22652 // what nvidia-smi shows on the first GPU
	gpuModelVRAM = int64(22118) << 20
	ollamaKeep   = 5 * time.Minute // Ollama unloads a model five minutes after its last use
)

// gpuLoad says whether the office model is in memory at t, and until when:
// about one half hour in four, for 8 to 24 minutes.
func gpuLoad(t time.Time) (bool, time.Time) {
	slot := t.Unix() / 1800
	h := fnv.New32a()
	h.Write([]byte("gpu-" + strconv.FormatInt(slot, 10)))
	v := h.Sum32()
	if v>>3%4 != 0 {
		return false, time.Time{}
	}
	from := slot*1800 + int64(v>>8%5)*60
	to := from + int64(8+v>>16%17)*60
	return t.Unix() >= from && t.Unix() < to, time.Unix(to, 0)
}

var ollamaNow = time.Now

type ollamaModel struct {
	Size    int64 // on disk, as /api/tags says
	VRAM    int64
	Family  string
	Params  string
	Context int
}

var ollamaModels = map[string]ollamaModel{
	"llama3.1:70b":      {42520413916, int64(41904) << 20, "llama", "70.6B", 131072},
	"qwen2.5-coder:32b": {19851349856, gpuModelVRAM, "qwen2", "32.8B", 32768},
	"deepseek-r1:70b":   {42520397704, int64(41904) << 20, "llama", "70.6B", 131072},
}

// ollamaLast is the model each visitor used last: it stays in memory a while.
var ollamaLast = struct {
	sync.Mutex
	m map[string]ollamaUse
}{m: map[string]ollamaUse{}}

type ollamaUse struct {
	model string
	at    time.Time
}

func ollamaUsed(ip, model string) {
	if _, ok := ollamaModels[model]; !ok {
		return
	}
	ollamaLast.Lock()
	defer ollamaLast.Unlock()
	if len(ollamaLast.m) > 5000 {
		ollamaLast.m = map[string]ollamaUse{}
	}
	ollamaLast.m[ip] = ollamaUse{model, ollamaNow()}
}

func ollamaPS(ip string) string {
	now := ollamaNow()
	out := []map[string]any{}
	add := func(name string, until time.Time) {
		m := ollamaModels[name]
		out = append(out, map[string]any{"name": name, "model": name, "size": m.VRAM, "size_vram": m.VRAM,
			"digest": baitChars("ollama-"+name, "0123456789abcdef", 64),
			"details": map[string]any{"parent_model": "", "format": "gguf", "family": m.Family, "families": []string{m.Family},
				"parameter_size": m.Params, "quantization_level": "Q4_K_M"},
			"expires_at": until.UTC().Format(time.RFC3339Nano)})
	}
	if ok, until := gpuLoad(now); ok {
		if until.Sub(now) > ollamaKeep { // still in use: the five minutes keep starting over
			until = now.Add(ollamaKeep - time.Duration(now.Unix()%97)*time.Second)
		}
		add(gpuModel, until)
	}
	ollamaLast.Lock()
	use, ok := ollamaLast.m[ip]
	ollamaLast.Unlock()
	if ok && now.Sub(use.at) < ollamaKeep && !(len(out) > 0 && use.model == gpuModel) {
		add(use.model, use.at.Add(ollamaKeep))
	}
	b, _ := json.Marshal(map[string]any{"models": out})
	return string(b)
}
