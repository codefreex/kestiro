// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/safegit"
)

// ChangedFiles lists files changed since ref (committed, staged, unstaged
// and new untracked files), relative to root. It refuses refs that look like
// options.
func ChangedFiles(ctx context.Context, root, ref string) ([]string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\n\x00") {
		return nil, fmt.Errorf("%q is not a git reference", ref)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	git := func(args ...string) (string, error) {
		out, err := safegit.Output(ctx, root, nil, args...) // it may be a stranger's project
		return string(out), err
	}
	if _, err := git("rev-parse", "--verify", "--quiet", ref+"^{commit}"); err != nil {
		return nil, fmt.Errorf("git does not know the reference %q (is this a git repository, and has the branch been fetched?)", ref)
	}
	// -z gives raw NUL-separated names: without it git quotes names with
	// non-ASCII or special characters ("caf\303\251.js"), which then match
	// no file. Both commands print paths relative to root (diff through
	// --relative, ls-files by default).
	diff, err := git("diff", "-z", "--name-only", "--diff-filter=ACMR", "--relative", ref, "--")
	if err != nil {
		return nil, err
	}
	untracked, _ := git("ls-files", "-z", "--others", "--exclude-standard")
	set := map[string]bool{}
	for _, l := range strings.Split(diff+"\x00"+untracked, "\x00") {
		if l != "" {
			set[l] = true
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out, nil
}

var (
	jsRelImportRe   = regexp.MustCompile(`(?:from\s+|require\(\s*|import\s*\(\s*|import\s+)["'](\.{1,2}/[^"']+)["']`)
	pyRelImportRe   = regexp.MustCompile(`(?m)^\s*from\s+(\.+)([\w.]*)\s+import\s+([\w, ]+)`)
	pyAbsImportRe   = regexp.MustCompile(`(?m)^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))`)
	phpIncludeRe    = regexp.MustCompile(`\b(?:require|include)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*)?["']([^"']+\.php)["']`)
	rubyRelativeRe  = regexp.MustCompile(`\brequire_relative\s+["']([^"']+)["']`)
	cIncludeRe      = regexp.MustCompile(`(?m)^\s*#\s*include\s+"([^"]+)"`)
	rustModRe       = regexp.MustCompile(`(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*;`)
	jsResolveSuffix = []string{"", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".vue", "/index.js", "/index.ts", "/index.tsx", "/index.jsx"}
)

// WithRelated adds the project files that changed files import or include
// ("plus what they call"), and same-package Go files.
func WithRelated(fsys fs.FS, all []File, changed []string) []string {
	exists := map[string]bool{}
	for _, f := range all {
		exists[f.Rel] = true
	}
	set := map[string]bool{}
	for _, c := range changed {
		set[c] = true
	}
	add := func(p string) {
		p = path.Clean(p)
		if exists[p] {
			set[p] = true
		}
	}
	for _, c := range changed {
		if !exists[c] {
			continue
		}
		b, err := fs.ReadFile(fsys, c)
		if err != nil || len(b) > MaxTextSize {
			continue
		}
		text := string(b)
		dir := path.Dir(c)
		switch LangOf(c) {
		case LangJS:
			for _, m := range jsRelImportRe.FindAllStringSubmatch(text, -1) {
				for _, suf := range jsResolveSuffix {
					add(path.Join(dir, m[1]+suf))
				}
			}
		case LangPython:
			for _, m := range pyRelImportRe.FindAllStringSubmatch(text, -1) {
				base := dir
				for i := 1; i < len(m[1]); i++ {
					base = path.Dir(base)
				}
				mod := strings.ReplaceAll(m[2], ".", "/")
				if mod != "" {
					add(path.Join(base, mod+".py"))
					add(path.Join(base, mod, "__init__.py"))
				}
				for _, name := range strings.Split(m[3], ",") {
					name = strings.TrimSpace(strings.Fields(name + " ")[0])
					add(path.Join(base, mod, name+".py"))
				}
			}
			for _, m := range pyAbsImportRe.FindAllStringSubmatch(text, -1) {
				mod := m[1]
				if mod == "" {
					mod = m[2]
				}
				p := strings.ReplaceAll(mod, ".", "/")
				add(p + ".py")
				add(path.Join(p, "__init__.py"))
			}
		case LangGo:
			for _, f := range all {
				if path.Dir(f.Rel) == dir && strings.HasSuffix(f.Rel, ".go") && !strings.HasSuffix(f.Rel, "_test.go") {
					set[f.Rel] = true
				}
			}
		case LangPHP:
			for _, m := range phpIncludeRe.FindAllStringSubmatch(text, -1) {
				add(path.Join(dir, strings.TrimPrefix(m[1], "/")))
			}
		case LangC, LangCPP:
			// "#include" looks next to the file first, then on the include
			// path; the project root and include/ are the usual entries.
			for _, m := range cIncludeRe.FindAllStringSubmatch(text, -1) {
				add(path.Join(dir, m[1]))
				add(m[1])
				add(path.Join("include", m[1]))
			}
		case LangRust:
			// "mod name;" loads name.rs or name/mod.rs. In main.rs, lib.rs
			// and mod.rs that is next to the file; in other files it is in
			// a folder named after the file.
			base := dir
			switch path.Base(c) {
			case "main.rs", "lib.rs", "mod.rs":
			default:
				base = path.Join(dir, strings.TrimSuffix(path.Base(c), ".rs"))
			}
			for _, m := range rustModRe.FindAllStringSubmatch(text, -1) {
				add(path.Join(base, m[1]+".rs"))
				add(path.Join(base, m[1], "mod.rs"))
			}
		case LangRuby:
			for _, m := range rubyRelativeRe.FindAllStringSubmatch(text, -1) {
				add(path.Join(dir, m[1]+".rb"))
				add(path.Join(dir, m[1]))
			}
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}
