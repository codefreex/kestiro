// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import "testing"

func TestCleanRepoURLDropsCredentials(t *testing.T) {
	cases := map[string]string{
		"https://user:ghp_secret@github.com/acme/api.git?x=1#y": "https://github.com/acme/api.git",
		"https://ghp_secret@github.com/acme/api.git":            "https://github.com/acme/api.git",
		"user:ghp_secret@github.com:acme/api.git":               "github.com:acme/api.git",
		"git@github.com:acme/api.git":                           "git@github.com:acme/api.git",
		"github.com/acme/api":                                   "github.com/acme/api",
		"":                                                      "",
	}
	for in, want := range cases {
		if got := CleanRepoURL(in); got != want {
			t.Errorf("CleanRepoURL(%q) = %q, want %q", in, got, want)
		}
	}
}
