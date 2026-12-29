// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func write(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCheckFindsWhatLeadsNowhere(t *testing.T) {
	root := write(t, map[string]string{
		"README.md": "# A\n[no](docs/gone.md)\n![no](docs/images/Shot.webp)\n<img src=\"docs/images/none.svg\">\n" +
			"[no](docs/guide.md#nothing)\n[no](/docs/guide.md)\n[no](../other/x.md)\n[no]: docs/none.md\n",
		"docs/guide.md":         "# Guide\n",
		"docs/images/shot.webp": "x",
	})
	_, got, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"README.md:2: docs/gone.md: no such file",
		"README.md:3: docs/images/Shot.webp: no such file",
		"README.md:4: docs/images/none.svg: no such file",
		"README.md:5: docs/guide.md#nothing: no such heading in docs/guide.md",
		"README.md:6: /docs/guide.md: write the way from this file, not from the top",
		"README.md:7: ../other/x.md: leads out of the repository",
		"README.md:8: docs/none.md: no such file",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestCheckAcceptsWhatIsThere(t *testing.T) {
	root := write(t, map[string]string{
		"README.md": "# Build & test `it`\n## Twice\n## Twice\n[a](#build--test-it) [b](#twice-1) [c](docs) [d](docs/guide.md#a-link) [e](https://example.com/x)\n" +
			"[f](mailto:a@example.com) `[g](gone.md)`\n```md\n[h](gone.md)\n```\n<a href=\"#here\">x</a> <a id=\"here\"></a>\n",
		"docs/guide.md": "# [A link](../README.md)\n",
		// What an installed package says about itself is not ours.
		"node_modules/x/README.md": "[no](gone.md)\n",
	})
	n, got, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || len(got) != 0 {
		t.Fatalf("read %d files, found %q", n, got)
	}
}
