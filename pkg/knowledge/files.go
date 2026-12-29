// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package knowledge

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Chunking: windows of chunkLines lines that overlap by chunkLines-chunkStep.
const (
	chunkLines = 40
	chunkStep  = 30
)

// skipDirs are never indexed: dependencies, build output, tool state.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	"target": true, ".venv": true, "venv": true, "__pycache__": true, ".next": true, ".cache": true, ".idea": true,
	".vscode": true, "coverage": true, ".terraform": true, ".gradle": true, "bin": true, "obj": true,
}

// skipExt are binary or generated files.
var skipExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".pdf": true, ".zip": true,
	".gz": true, ".tgz": true, ".tar": true, ".jar": true, ".war": true, ".class": true, ".exe": true, ".dll": true,
	".so": true, ".dylib": true, ".bin": true, ".wasm": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true,
	".mp3": true, ".mp4": true, ".mov": true, ".db": true, ".sqlite": true, ".lock": true, ".min.js": true, ".map": true,
	".pyc": true, ".o": true, ".a": true,
}

// SkipFile reports a file that is never indexed: a path relative to the
// project, with "/", inside a folder of dependencies, build output or tool
// state, or a binary or generated file.
func SkipFile(p string) bool {
	dir, name := path.Split(p)
	for _, d := range strings.Split(strings.TrimSuffix(dir, "/"), "/") {
		if skipDir(d) {
			return true
		}
	}
	return skipName(name)
}

func skipDir(name string) bool {
	return skipDirs[name] || strings.HasPrefix(name, ".") && name != ".github"
}

func skipName(name string) bool {
	lower := strings.ToLower(name)
	return skipExt[filepath.Ext(lower)] || strings.HasSuffix(lower, ".min.js")
}

// ResolveInside returns the absolute folder for rel inside root, refusing
// absolute paths, ".." and links that lead outside the project.
func ResolveInside(root, rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." {
		return filepath.Abs(root)
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) || filepath.VolumeName(rel) != "" || len(rel) > 1 && rel[1] == ':' {
		return "", ErrOutsideProject
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", ErrOutsideProject
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("find the project folder: %w", err)
	}
	full := filepath.Join(absRoot, clean)
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", fmt.Errorf("find %s: %w", rel, err)
	}
	if real != realRoot && !strings.HasPrefix(real, realRoot+string(filepath.Separator)) {
		return "", ErrOutsideProject
	}
	return real, nil
}

// RelInside is the name of p, a path from ResolveInside, relative to root and
// with "/". Both may be written in more than one way (a link, or a short
// Windows name such as RUNNER~1), so the real root is tried too.
func RelInside(root, p string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	roots := []string{abs}
	if real, err := filepath.EvalSymlinks(abs); err == nil && real != abs {
		roots = append(roots, real)
	}
	for _, r := range roots {
		rel, err := filepath.Rel(r, p)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel), nil
		}
	}
	return "", ErrOutsideProject
}

// FileDocs walks dir (inside root) and returns its text files as chunks with
// paths relative to root. Links are not followed; binary and very large
// files are skipped.
func (x *Index) FileDocs(ctx context.Context, root, dir string) ([]Doc, error) {
	// A walk does not follow a link, not even the folder it starts at.
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	base, err := RelInside(root, dir)
	if err != nil {
		return nil, err
	}
	var docs []Doc
	files := 0
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && skipDir(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if skipName(name) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > x.opts.MaxFileBytes || info.Size() == 0 {
			return nil
		}
		if files >= x.opts.MaxFiles {
			return filepath.SkipAll
		}
		b, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(b, 0) >= 0 {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}
		files++
		docs = append(docs, ChunkText(path.Join(base, filepath.ToSlash(rel)), string(b))...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return docs, nil
}

// ChunkText splits a file into overlapping line windows.
func ChunkText(path, text string) []Doc {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var out []Doc
	for start := 0; start < len(lines); start += chunkStep {
		end := start + chunkLines
		if end > len(lines) {
			end = len(lines)
		}
		body := strings.Join(lines[start:end], "\n")
		if strings.TrimSpace(body) != "" {
			out = append(out, Doc{Path: path, LineStart: start + 1, LineEnd: end, Text: body})
		}
		if end == len(lines) {
			break
		}
	}
	return out
}

// IndexFolder indexes a code or documents source from the files under
// root/src.Path. It marks the source failed on error.
func (x *Index) IndexFolder(ctx context.Context, sourceID, root string) (Source, error) {
	s, err := x.Source(ctx, sourceID)
	if err != nil {
		return Source{}, err
	}
	dir, err := ResolveInside(root, s.Path)
	if err != nil {
		x.MarkFailed(ctx, sourceID, err)
		return Source{}, err
	}
	docs, err := x.FileDocs(ctx, root, dir)
	if err != nil {
		x.MarkFailed(ctx, sourceID, err)
		return Source{}, err
	}
	return x.Replace(ctx, sourceID, docs)
}
