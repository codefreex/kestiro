// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"io/fs"
	"path"
	"sort"
	"strings"
)

// Graph says which package brings in which other one, as the lockfiles
// record it.
type Graph struct {
	byName map[string]Package
	needed map[string][]string // package -> packages that depend on it
}

// SameName reports whether two names stand for one package: some registries
// take Django and django as the same.
func SameName(eco Ecosystem, a, b string) bool { return graphKey(eco, a) == graphKey(eco, b) }

func graphKey(eco Ecosystem, name string) string {
	switch eco {
	case PyPI:
		name = normalizePyPI(name)
	case Packagist, NuGet:
		name = strings.ToLower(name)
	}
	return string(eco) + "|" + name
}

// NewGraph builds the graph of the packages found in a project.
func NewGraph(pkgs []Package) *Graph {
	g := &Graph{byName: map[string]Package{}, needed: map[string][]string{}}
	for _, p := range pkgs {
		k := graphKey(p.Ecosystem, p.Name)
		if have, ok := g.byName[k]; !ok || p.Direct && !have.Direct {
			g.byName[k] = p
		}
		for _, r := range p.Requires {
			rk := graphKey(p.Ecosystem, r)
			g.needed[rk] = appendUnique(g.needed[rk], k)
		}
	}
	for k := range g.needed {
		sort.Strings(g.needed[k])
	}
	return g
}

// maxHops bounds how far a chain of dependencies is followed.
const maxHops = 8

// Chain finds the shortest way from a package for which used is true to p.
// The result starts with that package and ends with p; it is empty when the
// lockfile does not record one.
func (g *Graph) Chain(p Package, used func(Package) bool) []Package {
	start := graphKey(p.Ecosystem, p.Name)
	type step struct {
		key  string
		next *step
		hops int
	}
	queue, seen := []*step{{key: start}}, map[string]bool{start: true}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if s.key != start {
			if q, ok := g.byName[s.key]; ok && used(q) {
				var out []Package
				for x := s; x != nil; x = x.next {
					y := g.byName[x.key]
					if x.key == start {
						y = p
					}
					out = append(out, y)
				}
				return out
			}
		}
		if s.hops >= maxHops {
			continue
		}
		for _, k := range g.needed[s.key] {
			if !seen[k] {
				seen[k] = true
				queue = append(queue, &step{key: k, next: s, hops: s.hops + 1})
			}
		}
	}
	return nil
}

// Installed reads the code of packages that are installed in the project's
// folder (node_modules, vendor, a Python environment).
type Installed struct {
	FS fs.FS
	// Dirs are the folders of the lockfiles; "." is the project's own.
	Dirs []string
	// indexed holds the import index of each package read so far.
	indexed map[string]*ImportIndex
}

// Bounds on how much of one installed package is read.
const (
	maxInstalledFiles = 600
	maxInstalledBytes = 1 << 20
)

func (in *Installed) folders(p Package) []string {
	var out []string
	for _, d := range append([]string{"."}, in.Dirs...) {
		switch p.Ecosystem {
		case NPM:
			out = append(out, path.Join(d, "node_modules", p.Name))
		case Packagist:
			out = append(out, path.Join(d, "vendor", strings.ToLower(p.Name)))
		case PyPI:
			for _, env := range []string{".venv", "venv", "env"} {
				for _, pat := range []string{path.Join(d, env, "lib", "python*", "site-packages"), path.Join(d, env, "Lib", "site-packages")} {
					sites, _ := fs.Glob(in.FS, pat)
					for _, s := range sites {
						for _, m := range pyModulesOf(p.Name) {
							out = append(out, path.Join(s, strings.ReplaceAll(m, ".", "/")))
						}
					}
				}
			}
		case Go:
			out = append(out, path.Join(d, "vendor", p.Name))
		}
	}
	return out
}

func (in *Installed) index(p Package) *ImportIndex {
	k := graphKey(p.Ecosystem, p.Name)
	if ix, ok := in.indexed[k]; ok {
		return ix
	}
	if in.indexed == nil {
		in.indexed = map[string]*ImportIndex{}
	}
	in.indexed[k] = nil
	in.FS = newInside(in.FS)
	var files []string
	for _, dir := range in.folders(p) {
		if st, err := fs.Stat(in.FS, dir); err != nil || !st.IsDir() {
			continue
		}
		_ = fs.WalkDir(in.FS, dir, func(f string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			base := strings.ToLower(d.Name())
			if d.IsDir() {
				if f != dir && (base == "node_modules" || base == "test" || base == "tests" || base == "__tests__" || base == "docs" || base == "examples" || strings.HasPrefix(base, ".")) {
					return fs.SkipDir
				}
				return nil
			}
			if len(files) >= maxInstalledFiles {
				return fs.SkipAll
			}
			if langOf(f) == p.Ecosystem && !strings.Contains(base, ".min.") && !strings.Contains(base, ".test.") {
				files = append(files, f)
			}
			return nil
		})
		if len(files) > 0 {
			break
		}
	}
	if len(files) == 0 {
		return nil
	}
	ix := BuildImportIndex(files, func(f string) ([]byte, error) {
		if st, err := fs.Stat(in.FS, f); err != nil || st.Size() > maxInstalledBytes {
			return nil, fs.ErrInvalid
		}
		return fs.ReadFile(in.FS, f)
	})
	in.indexed[k] = ix
	return ix
}

// Through extends an answer for a package the code does not import itself:
// it names the packages that bring it in, and looks whether the last of them
// calls a vulnerable function.
func Through(r Reach, p Package, a Advisory, ix *ImportIndex, g *Graph, in *Installed) Reach {
	if r.State != ReachNotImported || g == nil {
		return r
	}
	chain := g.Chain(p, ix.Uses)
	if len(chain) < 2 {
		return r
	}
	for _, q := range chain {
		r.Chain = append(r.Chain, q.Name)
	}
	if in == nil || in.FS == nil {
		return r
	}
	from := in.index(chain[len(chain)-2])
	if from == nil {
		return r
	}
	if x := from.ReachAdvisory(p, a); x.State == ReachCalled {
		r.State, r.Where, r.Symbol, r.Named = ReachThrough, x.Where, x.Symbol, x.Named
	}
	return r
}
