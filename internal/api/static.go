// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bytes"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

// staticHandler serves the built console from an fs.FS: files as they are,
// with their content type; any other path gets index.html (single-page app
// fallback). Hashed files under /assets/ are cached for a year; index.html,
// sw.js and manifest.webmanifest are revalidated on every load.
type staticHandler struct {
	fsys    fs.FS
	modTime time.Time
}

func newStaticHandler(fsys fs.FS) *staticHandler {
	return &staticHandler{fsys: fsys, modTime: time.Now()}
}

var extraTypes = map[string]string{
	".webmanifest": "application/manifest+json",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".svg":         "image/svg+xml",
	".webp":        "image/webp",
	".woff2":       "font/woff2",
	".woff":        "font/woff",
	".glb":         "model/gltf-binary",
	".gltf":        "model/gltf+json",
	".mp3":         "audio/mpeg",
	".ogg":         "audio/ogg",
	".wav":         "audio/wav",
	".ico":         "image/x-icon",
	".json":        "application/json",
	".html":        "text/html; charset=utf-8",
	".txt":         "text/plain; charset=utf-8",
	".png":         "image/png",
}

func contentType(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if t, ok := extraTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		return t
	}
	return "application/octet-stream"
}

func (h *staticHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeProblem(w, r, problemf("method_not_allowed", "Only reading is allowed here."))
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	b, err := fs.ReadFile(h.fsys, name)
	if err != nil {
		// Not a file: a client-side route gets index.html. A missing file
		// (hashed asset, image) is a real 404, so a stale page never loads
		// HTML as a script.
		if strings.HasPrefix(name, "assets/") || path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
		name = "index.html"
		b, err = fs.ReadFile(h.fsys, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	hd := w.Header()
	hd.Set("Content-Type", contentType(name))
	switch {
	case strings.HasPrefix(name, "assets/"):
		hd.Set("Cache-Control", "public, max-age=31536000, immutable")
	case name == "index.html" || name == "sw.js" || name == "manifest.webmanifest":
		hd.Set("Cache-Control", "no-cache")
	default:
		hd.Set("Cache-Control", "public, max-age=3600")
	}
	http.ServeContent(w, r, name, h.modTime, bytes.NewReader(b))
}

var _ io.Reader = (*bytes.Reader)(nil)
