// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import "testing"

// Deleting the root or home folder is caught behind pipes, background
// jobs, sub-shells and wrapper commands with their own options.
func TestRecursiveDeleteBehindWrappersAndPipes(t *testing.T) {
	dangerous := []string{
		"sudo -u root rm -rf /",
		"true | rm -rf ~",
		"(rm -rf /)",
		"echo hi & rm -rf /",
		"find . -name x | xargs -0 rm -rf /",
		"nohup rm -rf ~ &",
		`eval "rm -rf /"`,
		"timeout 10 rm -rf $HOME",
		"env FOO=1 /bin/rm -fr /*",
		"$(rm -rf ~/)",
	}
	for _, c := range dangerous {
		if r := Command(c); !r.Has("delete_root") {
			t.Errorf("%q not flagged as deleting the root or home folder: %+v", c, r.Signals)
		}
	}
	safe := []string{
		"echo rm -rf /",
		"rm -rf ./build",
		"git commit -m 'rm -rf / is bad'",
		"ls -la | grep rm",
	}
	for _, c := range safe {
		if r := Command(c); r.Has("delete_root") {
			t.Errorf("%q wrongly flagged: %+v", c, r.Signals)
		}
	}
}
