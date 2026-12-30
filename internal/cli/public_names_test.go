// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Instructions name only places that belong to Kestiro. A stranger who takes a
// name that is still free would run a program on our users' computers. Take a
// name out of this list once the package is published under it. On npm only
// `kestiro` is a package to install; the ones under @kestiro are its parts.
func TestREADME_NamesNoPackageThatIsNotOurs(t *testing.T) {
	bad := regexp.MustCompile("(?i)(npm (install|i|add)|pnpm (add|dlx)|yarn (global )?add|npx)( -\\S+| --\\S+)* (@kestiro/|kestiro[\\w-])|kestiro/(tap|scoop-bucket|homebrew-tap)|kestiro-bin|(brew|scoop|winget|choco) install \\S*kestiro|pipx? install( -\\S+)* [\"']?[\\w\\-@]*kestiro|(gem|composer) (install|require) \\S*kestiro")
	for text, want := range map[string]bool{
		"pip install kestiro": true, "pip install -U kestiro-protect": true, "pip install \"kestiro[flask]\"": true, "pipx install kestiro": true, "npm i -g @kestiro/cli": true, "npm install -g kestiro-cli": true, "npx kestiros": true,
		"npm install -g kestiro": false, "npx kestiro scan": false, "npm install -g kestiro@0.1.1": false,
		"pip install ../kestiro/sdks/python": false, "pip install ./kestiro": false, "pnpm install": false,
	} {
		if bad.MatchString(text) != want {
			t.Errorf("%q: found %v, want %v", text, !want, want)
		}
	}
	root := filepath.Join("..", "..")
	files := []string{filepath.Join(root, "README.md"), filepath.Join(root, "CONTRIBUTING.md"), filepath.Join(root, "packaging", "npm", "README.md")}
	for _, g := range []string{"docs/*.md", "docs/guides/*.md", "docs/releases/*.md", "docs/reference/*.md", "sdk/*/README.md", "editors/*/README.md", "../docs/site/*.md", "../sdks/*/README.md", "../integrations/*/README.md"} {
		m, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(g)))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Error(err)
			continue
		}
		for _, m := range bad.FindAllString(string(b), -1) {
			t.Errorf("%s tells people to use %q", filepath.ToSlash(f), m)
		}
	}
}
