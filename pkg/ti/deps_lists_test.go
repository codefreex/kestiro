// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestREQ_MON010_TheWatchFollowsListsAndReplacements: the watch sees the
// lists that a list includes, a list in any folder named requirements, and
// the module that a replace line puts in the place of another one.
func TestREQ_MON010_TheWatchFollowsListsAndReplacements(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"included":        {map[string]string{"requirements.txt": "-r reqs/common.pip\nflask==1.0\n", "reqs/common.pip": "django==3.2.0\n"}, "reqs/common.pip django@3.2.0 requirements.txt flask@1.0"},
		"named by folder": {map[string]string{"api/requirements/dev.txt": "django==3.2.0\n"}, "api/requirements/dev.txt django@3.2.0"},
		"only a limit":    {map[string]string{"requirements.txt": "-c constraints.txt\nflask\n", "constraints.txt": "flask==1.0\ndjango==3.2.0\n"}, "constraints.txt flask@1.0"},
		"replaced":        {map[string]string{"go.mod": "module x\n\ngo 1.22.1\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => example.com/b v1.2.0\n"}, "go.mod example.com/b@1.2.0"},
		"a folder":        {map[string]string{"go.mod": "module x\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => ../a\n"}, ""},
	} {
		dir := t.TempDir()
		for f, text := range c.files {
			writeFile(t, dir, f, text)
		}
		comps, warns, err := FindComponents(dir)
		if err != nil || len(warns) > 0 {
			t.Fatalf("%s: %v %v", name, err, warns)
		}
		var got []string
		for _, x := range comps {
			got = append(got, x.File+" "+x.Name+"@"+x.Version)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// TestREQ_MON010_TheWatchReadsNoFileOutside: a lock file that is a link is
// not followed out of the project.
func TestREQ_MON010_TheWatchReadsNoFileOutside(t *testing.T) {
	top := t.TempDir()
	writeFile(t, top, "private.txt", "made-up-private-value==1.0\n")
	writeFile(t, top, "private.lock", "[[package]]\nname = \"made-up-private-value\"\nversion = \"1.0\"\n")
	writeFile(t, top, "project/requirements.txt", "-r notes\nflask==1.0\n")
	for to, at := range map[string]string{"private.txt": "notes", "private.lock": "poetry.lock"} {
		if err := os.Symlink(filepath.Join(top, to), filepath.Join(top, "project", at)); err != nil {
			t.Skipf("no links on this computer: %v", err)
		}
	}
	comps, _, err := FindComponents(filepath.Join(top, "project"))
	if err != nil || len(comps) != 1 || comps[0].Name != "flask" {
		t.Errorf("%+v, %v", comps, err)
	}
}
