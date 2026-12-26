// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/scan"
)

// ProjectFiles is GET /projects/{id}/files: the project's files whose path
// matches a search, for the thread composer's @ menu. Only paths are served,
// never file contents.
type ProjectFiles struct {
	Items []ProjectFile `json:"items"`
	// Total is how many files matched before the limit.
	Total int `json:"total"`
	// Inventory is complete, or unavailable when the folder could not be read.
	Inventory string `json:"inventory"`
}

// ProjectFile is one file of a project folder.
type ProjectFile struct {
	Path string `json:"path"`
	Lang string `json:"lang,omitempty"`
	Test bool   `json:"test,omitempty"`
}

// projectFilesTTL is how long a project's file list is reused between
// searches, so typing after @ does not walk the folder on every key.
var projectFilesTTL = 20 * time.Second

type filesEntry struct {
	at    time.Time
	files []scan.File
}

var (
	projectFilesMu    sync.Mutex
	projectFilesCache = map[string]filesEntry{}
)

func (s *Server) projectFileList(ctx context.Context, root string) ([]scan.File, error) {
	projectFilesMu.Lock()
	e, ok := projectFilesCache[root]
	projectFilesMu.Unlock()
	if ok && time.Since(e.at) < projectFilesTTL {
		return e.files, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	files, err := scan.ListFiles(ctx, os.DirFS(root))
	if err != nil {
		return nil, err
	}
	projectFilesMu.Lock()
	projectFilesCache[root] = filesEntry{at: time.Now(), files: files}
	projectFilesMu.Unlock()
	return files, nil
}

// fileRank orders matches: a file name that starts with the search first,
// then a file name that contains it, then a path that contains it; build
// output and tests after the rest; shorter paths first.
func fileRank(f scan.File, q string) (int, bool) {
	p := strings.ToLower(f.Rel)
	if q == "" {
		r := 0
		if f.Built {
			r += 4
		}
		if f.Test {
			r += 2
		}
		return r, true
	}
	base := path.Base(p)
	r := 0
	switch {
	case strings.HasPrefix(base, q):
	case strings.Contains(base, q):
		r = 1
	case strings.Contains(p, q):
		r = 2
	default:
		return 0, false
	}
	if f.Built {
		r += 6
	} else if f.Test {
		r += 3
	}
	return r, true
}

// GET /projects/{project_id}/files?q=&limit=
func (s *Server) hProjectFiles(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(r.URL.Query().Get("q"), `\`, "/")))
	if len(q) > 200 {
		writeProblem(w, r, invalidField("q", "Keep the search under 200 characters."))
		return
	}
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			writeProblem(w, r, invalidField("limit", "limit must be a number from 1 to 100."))
			return
		}
		limit = n
	}
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := ProjectFiles{Items: []ProjectFile{}, Inventory: "complete"}
	files, err := s.projectFileList(r.Context(), p.Root)
	if err != nil {
		out.Inventory = "unavailable"
		writeJSON(w, http.StatusOK, out)
		return
	}
	type hit struct {
		f    scan.File
		rank int
	}
	var hits []hit
	for _, f := range files {
		if rk, ok := fileRank(f, q); ok {
			hits = append(hits, hit{f, rk})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].rank != hits[j].rank {
			return hits[i].rank < hits[j].rank
		}
		if len(hits[i].f.Rel) != len(hits[j].f.Rel) {
			return len(hits[i].f.Rel) < len(hits[j].f.Rel)
		}
		return hits[i].f.Rel < hits[j].f.Rel
	})
	out.Total = len(hits)
	for i := 0; i < len(hits) && i < limit; i++ {
		f := hits[i].f
		out.Items = append(out.Items, ProjectFile{Path: f.Rel, Lang: string(f.Lang), Test: f.Test})
	}
	writeJSON(w, http.StatusOK, out)
}
