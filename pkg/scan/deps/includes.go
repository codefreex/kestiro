// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	reqIncludeRe = regexp.MustCompile(`^(?:-([rc])\s*|--(requirement|constraint)(?:\s*=\s*|\s+))(\S.*)$`)
	driveRe      = regexp.MustCompile(`^[A-Za-z]:`)

	pyDynamicRe  = regexp.MustCompile(`(?m)^\s*dynamic\s*=\s*\[[^\]]*dependencies["'][^\]]*\]`)
	pyPoetryRe   = regexp.MustCompile(`(?m)^\s*\[tool\.poetry\.(?:group\.main\.)?dependencies\]`)
	pyFromFileRe = regexp.MustCompile(`(?m)^\s*([\w.\-]+)\s*=\s*\{\s*file\s*=\s*(\[[^\]]*\]|"[^"]*"|'[^']*')`)
	pySetupRe    = regexp.MustCompile(`(?m)^[^#\n]*?\b(?:install_requires|extras_require|setup_requires|tests_require|options\.extras_require)\b(.*)$`)
	pyNoneRe     = regexp.MustCompile(`^\s*=\s*(?:\[\s*\]|\{\s*\}|\(\s*\)|None\b)`)
)

// isReq reports whether a file is a list of requirements, by its name or
// because another list includes it.
func (r *reader) isReq(file string) bool { return r.reqs[file] || isRequirementsName(file) }

// include is a list that another file names.
type include struct {
	file string
	only bool // a constraint: it gives versions, but asks for no package
}

// includes lists what a requirements file, or a pyproject.toml, includes.
func (r *reader) includes(file string) []include {
	var out []include
	if path.Base(file) == "pyproject.toml" {
		for _, f := range dynamicFiles(r.file(file)) {
			out = append(out, include{file: f})
		}
		return out
	}
	for _, l := range strings.Split(r.lockText(file), "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "-") {
			continue
		}
		l, _, _ = strings.Cut(l, " #")
		if m := reqIncludeRe.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			out = append(out, include{file: strings.Trim(m[3], `"' `), only: m[1] == "c" || m[2] == "constraint"})
		}
	}
	return out
}

// follow adds the lists that the given files include with -r and -c. Their
// names can be anything. A list with a usual name that is not among the files
// was left out on purpose, so it stays out.
func (r *reader) follow(files []string) ([]string, []Open) {
	var open []Open
	files = slices.Clone(files)
	in := map[string]bool{}
	for _, f := range files {
		in[f] = true
	}
	asks := map[string][]string{} // the lists that the -r lines of a list name
	given := files[:len(files):len(files)]
	for i := 0; i < len(files); i++ {
		f := files[i]
		if !r.isReq(f) && (path.Base(f) != "pyproject.toml" || r.covered(f)) {
			continue
		}
		seen := map[string]bool{}
		for _, inc := range r.includes(f) {
			say := func(why string) {
				if !seen[why] {
					seen[why] = true
					open = append(open, Open{File: f, Problem: f + " includes " + why + ", so its packages were not checked."})
				}
			}
			name := strings.ReplaceAll(inc.file, `\`, "/")
			if strings.Contains(name, "://") {
				say("a list from an address, which was not read") // the address may hold a password
				continue
			}
			short := name[:min(len(name), 200)]
			to := path.Join(path.Dir(f), name)
			if strings.HasPrefix(name, "/") || driveRe.MatchString(name) || !fs.ValidPath(to) {
				say(short + ", which is outside the project")
				continue
			}
			r.join(f, to)
			if inc.only {
				r.limits[to], r.pins[to] = true, true
			} else {
				asks[f] = append(asks[f], to)
			}
			if in[to] {
				continue
			}
			if st, err := fs.Stat(r.fsys, to); errors.Is(err, errOutside) {
				say(short + ", which is behind a link that leads outside the project")
				continue
			} else if err != nil || st.IsDir() {
				say(short + ", which could not be read")
				continue
			}
			if IsPackageFile(to) {
				continue
			}
			in[to], r.reqs[to] = true, true
			files = append(files, to)
		}
	}
	// What a constraint includes is a constraint too, unless a list that asks
	// for packages includes it as well. requirements.txt stays a list when
	// dev-requirements.in takes its versions.
	real := map[string]bool{}
	todo := slices.DeleteFunc(slices.Clone(given), func(f string) bool {
		return r.limits[f] && (!isRequirementsName(f) || strings.Contains(path.Base(f), "constraint"))
	})
	for len(todo) > 0 {
		f := todo[len(todo)-1]
		if todo = todo[:len(todo)-1]; !real[f] {
			real[f] = true
			todo = append(todo, asks[f]...)
		}
	}
	for _, list := range asks {
		for _, f := range list {
			r.limits[f] = true
		}
	}
	for f := range real {
		delete(r.limits, f)
	}
	return files, open
}

// join notes that two lists are installed together: a constraint in one of
// them counts for all.
func (r *reader) join(a, b string) {
	if a, b = r.set(a), r.set(b); a != b {
		r.sets[a] = b
	}
}

func (r *reader) set(f string) string {
	for r.sets[f] != "" {
		if up := r.sets[r.sets[f]]; up != "" {
			r.sets[f] = up
		}
		f = r.sets[f]
	}
	return f
}

// names collects, for each set of lists that are installed together, the
// packages that the lists ask for and those a constraint gives a version.
func (r *reader) names(files []string) {
	r.asked, r.limited = map[string]map[string]bool{}, map[string]map[string]bool{}
	put := func(to map[string]map[string]bool, f, name string) {
		set := r.set(f)
		if to[set] == nil {
			to[set] = map[string]bool{}
		}
		to[set][normalizePyPI(name)] = true
	}
	for f := range r.pins {
		for _, k := range r.lock(f).pkgs {
			if k.Version != "" {
				put(r.limited, f, k.Name)
			}
		}
		// pip install -c constraints.txt . takes the packages from there.
		for _, d := range pythonDeclared(r.file(path.Join(path.Dir(f), "pyproject.toml")), false) {
			put(r.asked, f, d.Name)
		}
	}
	for _, f := range files {
		if r.isReq(f) && !r.limits[f] {
			for _, k := range r.lock(f).pkgs {
				put(r.asked, f, k.Name)
			}
		}
	}
}

// requirements drops the lines of a list that another file says better, and
// names the packages whose version is not known. A constraint installs
// nothing by itself: it only counts for a package that a list asks for, and
// unasked is the number of the others.
func (r *reader) requirements(f string, pkgs []Package, files []string) (keep []Package, open []string, unasked int) {
	dir, compiled, set := path.Dir(f), strings.HasSuffix(f, ".in"), r.set(f)
	for _, k := range pkgs {
		name := normalizePyPI(k.Name)
		if r.limits[f] && (k.Version == "" || !r.asked[set][name]) {
			if k.Version != "" {
				unasked++
			}
			continue
		}
		if compiled && r.pinnedPython(dir, k.Name, k.Version, files) {
			continue
		}
		if keep = append(keep, k); k.Version == "" && !r.lockedPython(dir, k.Name) && !r.limited[set][name] {
			open = append(open, k.Name)
		}
	}
	return keep, open, unasked
}

func unaskedNote(file string, n int) string {
	if n == 1 {
		return file + " gives the version of 1 package that no list asks for, so it was not checked."
	}
	return fmt.Sprintf("%s gives the versions of %d packages that no list asks for, so they were not checked.", file, n)
}

// dynamicFiles lists the files that [tool.setuptools.dynamic] takes packages
// from.
func dynamicFiles(text string) []string {
	at := strings.Index(text, "[tool.setuptools.dynamic")
	if at < 0 || !pyDynamicRe.MatchString(text) {
		return nil
	}
	var out []string
	for _, m := range pyFromFileRe.FindAllStringSubmatch(text[at:], -1) {
		if slices.Contains([]string{"version", "readme", "description", "license"}, m[1]) {
			continue
		}
		for _, s := range tomlTextRe.FindAllStringSubmatch(m[2], -1) {
			out = append(out, s[1]+s[2])
		}
	}
	return out
}

// pythonSetup says that a setup.py or setup.cfg names packages. They are the
// result of a program, or in a format of their own, and are not read.
func pythonSetup(file, text string) string {
	for _, m := range pySetupRe.FindAllStringSubmatch(text, -1) {
		if !pyNoneRe.MatchString(m[1]) {
			return file + " lists packages in a way that is not read, so they were not checked. Commit a lock file, or list them in pyproject.toml, then scan again."
		}
	}
	return ""
}

// pythonDynamic says that a pyproject.toml leaves its packages to the build,
// unless they are in a file that is read or named by itself.
func (r *reader) pythonDynamic(file, text string) string {
	// Poetry reads its own table when the packages are dynamic.
	if !pyDynamicRe.MatchString(text) || len(dynamicFiles(text)) > 0 || pyPoetryRe.MatchString(text) {
		return ""
	}
	for _, n := range []string{"setup.py", "setup.cfg"} {
		if f := path.Join(path.Dir(file), n); pythonSetup(f, r.file(f)) != "" {
			return ""
		}
	}
	return file + " leaves its packages to the build, so they were not checked. Commit a lock file, then scan again."
}
