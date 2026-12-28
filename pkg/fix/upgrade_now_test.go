// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"strings"
	"testing"
)

// TestREQ_CMP023_EveryFileThatAScanReadsIsReadAgain: whatever the name of the
// file of a finding, the flawed version in it is seen, and a file in which
// nobody can tell does not close the finding.
func TestREQ_CMP023_EveryFileThatAScanReadsIsReadAgain(t *testing.T) {
	for name, c := range map[string]struct {
		file, text, pkg string
		flawed          string
		unknown         bool
	}{
		"included list":            {"reqs/common.pip", "django==3.2.0\n", "django", "3.2.0", false},
		"included, no ending":      {"reqs/common", "django==3.2.0\n", "django", "3.2.0", false},
		"included, and removed":    {"reqs/common.pip", "flask==1.0\n", "django", "", false},
		"written another way":      {"requirements.txt", "Django==3.2.0\n", "django", "3.2.0", false},
		"no version any more":      {"requirements.txt", "django\n", "django", "", true},
		"a range now":              {"package.json", `{"dependencies":{"lodash":"^3.2.0"}}`, "lodash", "", true},
		"a range of another":       {"package.json", `{"dependencies":{"left-pad":"^3.2.0"}}`, "lodash", "", false},
		"a text now":               {"requirements.txt", "All packages of this project moved away.\n", "django", "", true},
		"a system package":         {"var/lib/dpkg/status", "Package: openssl\nVersion: 3.2.0\n", "openssl", "", true},
		"a system package, rootfs": {"rootfs/lib/apk/db/installed", "P:openssl\nV:3.2.0\n", "openssl", "", true},
		"a plugin of a site":       {"wp-content/plugins/x/x.php", "<?php\n/*\nPlugin Name: X\nVersion: 3.2.0\n*/\n", "x", "", true},
		"an image recipe":          {"Dockerfile", "FROM alpine\nRUN pip install invented\n", "invented", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := PackageNow(context.Background(), project(t, map[string]string{c.file: c.text}), depFinding(c.file, c.pkg, "3.2.0", "3.2.9"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(p.Flawed, " "); got != c.flawed || (p.Unknown != "") != c.unknown {
				t.Errorf("flawed %q, unknown %q: %+v", got, p.Unknown, p)
			}
		})
	}
}
