// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codefreex/kestiro/pkg/bench"
)

// benchmarkDocs finds docs/benchmarks: in the public repository beside the
// source, in the project it is made from one folder higher. There not-public.txt
// names what the copy leaves out.
func benchmarkDocs(t *testing.T) (dir string, leftOut []string) {
	t.Helper()
	for _, up := range []string{"../..", "../../.."} {
		d := filepath.Join(filepath.FromSlash(up), "docs", "benchmarks")
		if _, err := os.Stat(d); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(d, "not-public.txt"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return d, strings.Fields(string(b))
	}
	t.Fatal("docs/benchmarks is missing, and the help names files in it")
	return "", nil
}

func isLeftOut(name string, leftOut []string) bool {
	return slices.ContainsFunc(leftOut, func(l string) bool {
		l = strings.TrimPrefix(l, "./")
		return name == l || strings.HasPrefix(name, l+"/")
	})
}

// Whoever has only the public repository finds every file the help names.
func TestREQ_BEN004_FilesNamedInHelpExist(t *testing.T) {
	dir, leftOut := benchmarkDocs(t)
	named := regexp.MustCompile(`docs/benchmarks(/[\w.\-]+)*`)
	found := 0
	check := func(where, text string) {
		for _, m := range named.FindAllString(text, -1) {
			found++
			name := strings.TrimPrefix(strings.TrimPrefix(strings.TrimRight(m, "."), "docs/benchmarks"), "/")
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
				t.Errorf("%s names %s, which does not exist", where, m)
			} else if isLeftOut(name, leftOut) {
				t.Errorf("%s names %s, which is not in the public copy", where, m)
			}
		}
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		text := []string{c.Short, c.Long, c.Example}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) { text = append(text, f.Usage, f.DefValue) })
		check(c.CommandPath(), strings.Join(text, "\n"))
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(Root(&App{}))
	for _, s := range bench.Suites {
		check("the suite "+s.Name, s.Needs)
	}
	if found < 8 {
		t.Errorf("only %d paths found in the help", found)
	}
}

// The public copy of docs/benchmarks holds nothing about our own servers and
// no private half.
func TestREQ_BEN004_PublicBenchmarkFilesHoldNothingPrivate(t *testing.T) {
	dir, leftOut := benchmarkDocs(t)
	private := regexp.MustCompile(`(?i)/opt/kestiro|/root/|/home/[a-z]|[A-Z]:[\\/](Users|kestiro)|root@|ssh_user|kst_admin|kestiro-(cloud|admin|secrets)|bench-?server|server-?[0-9]-|BEGIN [A-Z ]*PRIVATE KEY|"private_half"`)
	address := regexp.MustCompile(`(^|[^\w.\-])((?:[0-9]{1,3}\.){3}[0-9]{1,3})($|[^\w.\-])`)
	files := 0
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel = filepath.ToSlash(rel); isLeftOut(rel, leftOut) {
			if e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if private.MatchString(rel) {
			t.Errorf("%s: the name is about our own computers", rel)
		}
		if e.IsDir() {
			return nil
		}
		files++
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if m := private.FindString(string(b)); m != "" {
			t.Errorf("%s holds %q", rel, m)
		}
		for _, m := range address.FindAllStringSubmatch(string(b), -1) {
			if !strings.HasPrefix(m[2], "127.") && m[2] != "0.0.0.0" {
				t.Errorf("%s holds the address %s", rel, m[2])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Errorf("only %d files in %s", files, dir)
	}
	for _, l := range leftOut {
		if !strings.HasPrefix(l, "./") {
			t.Errorf("not-public.txt: %s must start with ./, or tar does not leave it out", l)
		} else if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(l))); err != nil {
			t.Errorf("not-public.txt: %v", err)
		}
	}
}
