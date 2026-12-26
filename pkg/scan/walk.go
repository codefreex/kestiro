// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// File is one file found in the project.
type File struct {
	Rel  string `json:"path"` // forward-slash path relative to the project
	Size int64  `json:"size"`
	Lang Lang   `json:"lang,omitempty"`
	// Built is true for build output (dist/, build/, .next/ ...) and bundles.
	Built bool `json:"built,omitempty"`
	// Test is true for test code and fixtures.
	Test bool `json:"test,omitempty"`
}

// Name is the base name.
func (f File) Name() string { return path.Base(f.Rel) }

// skipDirs are never walked: dependencies, tool caches and VCS data.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true, "third_party": true,
	"third-party": true, "bower_components": true, "jspm_packages": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, ".nox": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true,
	"site-packages": true, ".gradle": true, ".terraform": true, "Pods": true, ".idea": true, ".kestiro": true,
	".yarn": true, ".pnpm-store": true, ".cache": true, ".parcel-cache": true, ".turbo": true, ".svelte-kit": true,
	"target": true, "coverage": true, ".nyc_output": true, "elm-stuff": true, ".bundle": true,
}

// builtDirs hold generated output. They are walked (front-end bundles can
// leak secrets) but code rules skip them.
var builtDirs = map[string]bool{
	"dist": true, "build": true, "out": true, ".next": true, ".nuxt": true, ".output": true,
}

// assetDirs hold served files; scripts and styles in them count as built,
// other files (for example public/index.php) do not.
var assetDirs = map[string]bool{
	"public": true, "static": true, "assets": true, "www": true, "wwwroot": true,
}

var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "testdata": true,
	"test-data": true, "test_data": true, "_mock_data": true, "test-fixtures": true, "test_fixtures": true,
	"fixtures": true, "__fixtures__": true, "__mocks__": true, "e2e": true, "cypress": true,
}

// kotlinTestSet matches the source folders of Kotlin and Android tests:
// jvmTest, commonTest, androidTest.
var kotlinTestSet = regexp.MustCompile(`^(?:common|jvm|js|native|android|androidUnit|ios|linux|macos|mingw|wasm\w*|integration|functional|nonJvm)Test$`)

// MaxTextSize bounds the files read for text analysis.
const MaxTextSize = 2 << 20

func isTestFile(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if testDirs[strings.ToLower(p)] || kotlinTestSet.MatchString(p) {
			return true
		}
	}
	orig := parts[len(parts)-1]
	name := strings.ToLower(orig)
	switch {
	case strings.HasSuffix(name, "_test.go"), strings.HasSuffix(name, "_test.py"), strings.HasPrefix(name, "test_") && strings.HasSuffix(name, ".py"),
		strings.HasSuffix(name, "_spec.rb"), strings.HasSuffix(name, "_test.rb"),
		classTestName(orig, ".java"), classTestName(orig, ".php"), classTestName(orig, ".cs"), classTestName(orig, ".kt"),
		strings.HasSuffix(name, "_test.c"), strings.HasSuffix(name, "_test.cc"),
		strings.HasSuffix(name, "_test.cpp"), strings.HasSuffix(name, "_unittest.cc"),
		strings.Contains(name, ".test."), strings.Contains(name, ".spec."),
		strings.Contains(name, ".stories."):
		return true
	}
	return false
}

// classTestName matches the Java, PHP, C# and Kotlin convention of naming a
// test class after the class it tests: UserTest.java, UserTests.cs,
// User_Test.php, or a file called just Test or Tests. A plain lower-case
// suffix match would also skip Latest.cs or Contest.kt, which are not tests.
func classTestName(name, ext string) bool {
	if !strings.HasSuffix(strings.ToLower(name), ext) {
		return false
	}
	stem := name[:len(name)-len(ext)]
	for _, suf := range []string{"Tests", "Test", "IT"} {
		if strings.HasSuffix(stem, suf) {
			before := stem[:len(stem)-len(suf)]
			// The suffix starts a new word: start of name, after _ or -,
			// or after a lower-case letter or digit (camel case).
			if before == "" {
				return true
			}
			c := before[len(before)-1]
			if c == '_' || c == '-' || c == '.' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
				return true
			}
		}
	}
	switch strings.ToLower(stem) {
	case "test", "tests":
		return true
	}
	return strings.HasSuffix(strings.ToLower(stem), "_test") || strings.HasSuffix(strings.ToLower(stem), "_tests")
}

func isBuiltPath(rel string) bool {
	parts := strings.Split(rel, "/")
	name := strings.ToLower(parts[len(parts)-1])
	ext := path.Ext(name)
	for _, p := range parts[:len(parts)-1] {
		lp := strings.ToLower(p)
		if builtDirs[lp] {
			return true
		}
		if assetDirs[lp] && (ext == ".js" || ext == ".mjs" || ext == ".css" || ext == ".map") {
			return true
		}
	}
	return strings.Contains(name, ".min.") || strings.Contains(name, ".bundle.") || strings.Contains(name, ".chunk.") ||
		strings.HasSuffix(name, ".map")
}

// walk lists the project files. include, when non-nil, limits the result to
// those relative paths (diff mode).
func walk(ctx context.Context, fsys fs.FS, include map[string]bool) ([]File, int, error) {
	var files []File
	skipped := 0
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "." {
				return err
			}
			skipped++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if d.IsDir() {
			if p != "." && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks and devices are not followed
		}
		if include != nil && !include[p] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			skipped++
			return nil
		}
		files = append(files, File{Rel: p, Size: info.Size(), Lang: LangOf(p), Built: isBuiltPath(p), Test: isTestFile(p)})
		return nil
	})
	if err != nil {
		return nil, skipped, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	return files, skipped, nil
}

// source reads files once and shares the bytes between analyzers.
type source struct {
	fsys  fs.FS
	mu    sync.Mutex
	cache map[string][]byte
	held  int // bytes in cache
	errs  map[string]error
}

// maxCacheBytes bounds the shared copies of file contents. Files past it are
// read again by each analyzer that needs them.
const maxCacheBytes = 256 << 20

func newSource(fsys fs.FS) *source {
	return &source{fsys: fsys, cache: map[string][]byte{}, errs: map[string]error{}}
}

var errTooBig = errors.New("file too large for text analysis")
var errBinary = errors.New("binary file")

// text returns a text file's bytes, or an error for large or binary files.
func (s *source) text(rel string) ([]byte, error) {
	s.mu.Lock()
	if b, ok := s.cache[rel]; ok {
		s.mu.Unlock()
		return b, nil
	}
	if err, ok := s.errs[rel]; ok {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	b, err := s.readLimited(rel)
	if err == nil && looksBinary(b) {
		err = errBinary
		b = nil
	}
	s.mu.Lock()
	if err != nil {
		s.errs[rel] = err
	} else if _, dup := s.cache[rel]; !dup && s.held+len(b) <= maxCacheBytes {
		s.cache[rel] = b
		s.held += len(b)
	}
	s.mu.Unlock()
	return b, err
}

func (s *source) readLimited(rel string) ([]byte, error) {
	f, err := s.fsys.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxTextSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxTextSize {
		return nil, errTooBig
	}
	return b, nil
}

// open gives streaming access (model files).
func (s *source) open(rel string) (fs.File, error) { return s.fsys.Open(rel) }

func looksBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// isMinified reports generated one-line code.
func isMinified(rel string, b []byte) bool {
	name := strings.ToLower(path.Base(rel))
	if strings.Contains(name, ".min.") {
		return true
	}
	sample := b
	if len(sample) > 16384 {
		sample = sample[:16384]
	}
	lines := bytes.Count(sample, []byte{'\n'}) + 1
	if len(sample) > 2000 && len(sample)/lines > 250 {
		return true
	}
	// One very long line among the first lines also marks generated code.
	// (The sample may end mid-line, so the last piece is ignored.)
	parts := bytes.Split(sample, []byte{'\n'})
	if len(parts) > 1 {
		parts = parts[:len(parts)-1]
	}
	for i, l := range parts {
		if i >= 50 {
			break
		}
		if len(l) > 2000 {
			return true
		}
	}
	return len(parts) == 0 && len(sample) > 2000
}
