package main

import (
	"embed"
	"net/http"
	"strings"
)

// The dots of the globe, one list per screen density (steps per edge 66, 90, 132
// and 174). Each says which country every dot of land belongs to. Made from
// Natural Earth 110m (public domain); the page loads only the one it needs.
//
//go:embed public/globe/*.json
var globeFS embed.FS

// globeDots serves /globe/N.json, and the same under /public.
func globeDots(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	j, err := globeFS.ReadFile("public/globe/" + name)
	if err != nil || !strings.HasSuffix(r.URL.Path, "/globe/"+name) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "max-age=86400")
	w.Write(j)
}
