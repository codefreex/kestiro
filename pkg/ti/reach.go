// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ImportIndex records which packages a project's own source code imports.
// It is a file-level check (is the package imported anywhere?), not a call
// graph: "imported" means the code could reach the flaw, not that it does.
type ImportIndex struct {
	npm    map[string]bool
	python map[string]bool
	gomod  []string
	rust   map[string]bool
	ruby   map[string]bool
	files  int
}

var (
	reJSImport = regexp.MustCompile(`(?:require\s*\(\s*|import\s*\(\s*|from\s+|import\s+)['"]([^'"./][^'"]*)['"]`)
	rePyImport = regexp.MustCompile(`^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import|import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*))`)
	reGoImport = regexp.MustCompile(`"([a-zA-Z0-9][^"\s]*\.[^"\s]*/[^"\s]*)"`)
	reRsUse    = regexp.MustCompile(`(?:^|\s)(?:use|extern\s+crate)\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
	reRbReq    = regexp.MustCompile(`require\s*\(?\s*['"]([^'"]+)['"]`)
)

// pythonModules maps PyPI names whose import name differs.
var pythonModules = map[string][]string{
	"pyyaml": {"yaml"}, "pillow": {"pil"}, "beautifulsoup4": {"bs4"}, "python-dateutil": {"dateutil"},
	"scikit-learn": {"sklearn"}, "opencv-python": {"cv2"}, "opencv-python-headless": {"cv2"}, "protobuf": {"google.protobuf", "google"},
	"pyjwt": {"jwt"}, "python-jose": {"jose"}, "attrs": {"attr", "attrs"}, "pycryptodome": {"crypto"}, "pycryptodomex": {"cryptodome"},
	"msgpack-python": {"msgpack"}, "python-multipart": {"multipart"}, "pymysql": {"pymysql"}, "psycopg2-binary": {"psycopg2"},
	"setuptools": {"setuptools", "pkg_resources"}, "google-cloud-storage": {"google.cloud.storage", "google"},
}

const maxSourceFiles = 20000
const maxSourceBytes = 2 << 20

// BuildImportIndex scans source files under root.
func BuildImportIndex(root string) *ImportIndex {
	ix := &ImportIndex{npm: map[string]bool{}, python: map[string]bool{}, rust: map[string]bool{}, ruby: map[string]bool{}}
	_ = filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			if p != root && (skipDirs[de.Name()] || strings.HasPrefix(de.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if ix.files >= maxSourceFiles {
			return filepath.SkipAll
		}
		ext := strings.ToLower(filepath.Ext(de.Name()))
		var scan func(line string)
		switch ext {
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte":
			scan = func(l string) {
				for _, m := range reJSImport.FindAllStringSubmatch(l, -1) {
					ix.npm[npmPackageOf(m[1])] = true
				}
			}
		case ".py":
			scan = func(l string) {
				m := rePyImport.FindStringSubmatch(l)
				if m == nil {
					return
				}
				mods := m[1]
				if mods == "" {
					mods = m[2]
				}
				for _, mod := range strings.Split(mods, ",") {
					mod = strings.ToLower(strings.TrimSpace(strings.Fields(mod + " ")[0]))
					ix.python[mod] = true
					if i := strings.IndexByte(mod, '.'); i > 0 {
						ix.python[mod[:i]] = true
					}
				}
			}
		case ".go":
			scan = func(l string) {
				for _, m := range reGoImport.FindAllStringSubmatch(l, -1) {
					ix.gomod = append(ix.gomod, m[1])
				}
			}
		case ".rs":
			scan = func(l string) {
				for _, m := range reRsUse.FindAllStringSubmatch(l, -1) {
					ix.rust[strings.ToLower(m[1])] = true
				}
			}
		case ".rb":
			scan = func(l string) {
				for _, m := range reRbReq.FindAllStringSubmatch(l, -1) {
					n := strings.ToLower(m[1])
					ix.ruby[n] = true
					if i := strings.IndexByte(n, '/'); i > 0 {
						ix.ruby[n[:i]] = true
					}
				}
			}
		default:
			return nil
		}
		info, err := de.Info()
		if err != nil || info.Size() > maxSourceBytes {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		ix.files++
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			scan(sc.Text())
		}
		return nil
	})
	return ix
}

func npmPackageOf(spec string) string {
	parts := strings.Split(spec, "/")
	if strings.HasPrefix(spec, "@") && len(parts) >= 2 {
		return strings.ToLower(parts[0] + "/" + parts[1])
	}
	return strings.ToLower(parts[0])
}

// Reach reports whether the project's code imports a component.
func (ix *ImportIndex) Reach(c Component) Reach {
	if ix == nil || ix.files == 0 {
		return ReachUnknown
	}
	switch c.Ecosystem {
	case EcoNPM:
		if ix.npm[strings.ToLower(c.Name)] {
			return ReachImported
		}
		return ReachNotImported
	case EcoPyPI:
		n := NormalizePackage(EcoPyPI, c.Name)
		cands := pythonModules[n]
		if len(cands) == 0 {
			cands = []string{strings.ReplaceAll(n, "-", "_"), strings.ReplaceAll(n, "-", "")}
		}
		for _, m := range cands {
			if ix.python[m] {
				return ReachImported
			}
		}
		return ReachNotImported
	case EcoGo:
		for _, imp := range ix.gomod {
			if imp == c.Name || strings.HasPrefix(imp, c.Name+"/") {
				return ReachImported
			}
		}
		return ReachNotImported
	case EcoCrates:
		if ix.rust[strings.ToLower(strings.ReplaceAll(c.Name, "-", "_"))] {
			return ReachImported
		}
		return ReachNotImported
	case EcoRubyGems:
		n := strings.ToLower(c.Name)
		if ix.ruby[n] || ix.ruby[strings.ReplaceAll(n, "-", "/")] {
			return ReachImported
		}
		return ReachNotImported
	}
	return ReachUnknown
}
