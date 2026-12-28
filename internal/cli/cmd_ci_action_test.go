// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/update"
)

// actionDir is the folder of our GitHub Action. It lies beside this module.
func actionDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../../../integrations/github-action")
	if err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(dir, "action.yml")) {
		t.Skip("integrations/github-action is not next to this module")
	}
	return dir
}

var (
	usesLine   = regexp.MustCompile(`(?m)^[ \t-]*uses:[ \t]*(.*?)[ \t]*\r?$`)
	pinnedUses = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+$`)
)

// checkPins fails for every outside action that is not named by its full
// commit id with the version beside it. It returns what it saw.
func checkPins(t *testing.T, where, text string) (seen []string) {
	t.Helper()
	for _, m := range usesLine.FindAllStringSubmatch(text, -1) {
		if strings.HasPrefix(m[1], "codefreex/kestiro/") {
			continue // our own, with a placeholder for the commit
		}
		seen = append(seen, m[1])
		if !pinnedUses.MatchString(m[1]) {
			t.Errorf("%s uses %q; want a full commit id with the version in a comment", where, m[1])
		}
	}
	return seen
}

// A tag can be moved to other code after somebody read it. A commit id cannot.
func TestCIInitPinsOutsideActions(t *testing.T) {
	out, errs, code := runCLI(t, "ci", "init", "--project", t.TempDir(), "--provider", "all", "--print", "--profile", "quick")
	if code != 0 {
		t.Fatal(errs)
	}
	seen := strings.Join(checkPins(t, "kestiro ci init", out), "\n")
	for _, want := range []string{"actions/checkout@", "github/codeql-action/upload-sarif@"} {
		if !strings.Contains(seen, want) {
			t.Errorf("the workflow does not use %s:\n%s", want, seen)
		}
	}
	if !regexp.MustCompile(`codeql-action/upload-sarif@\S+ # v4\.`).MatchString(seen) {
		t.Errorf("the upload does not use version 4:\n%s", seen)
	}
}

func TestActionPinsOutsideActions(t *testing.T) {
	dir := actionDir(t)
	for _, f := range []string{"action.yml", "README.md"} {
		seen := checkPins(t, f, read(t, filepath.Join(dir, f)))
		if len(seen) == 0 {
			t.Errorf("%s uses no outside action, so this test checks nothing", f)
		}
	}
	// Both ways to run Kestiro on GitHub use the same reviewed versions.
	out, _, _ := runCLI(t, "ci", "init", "--project", t.TempDir(), "--provider", "github", "--print")
	for _, u := range checkPins(t, "kestiro ci init", out) {
		if !strings.Contains(read(t, filepath.Join(dir, "action.yml"))+read(t, filepath.Join(dir, "README.md")), u) {
			t.Errorf("the Action does not use the same %q", u)
		}
	}
}

// The path people copy into "uses:" and the folder of run-local.sh must exist
// in the repository they are read in. In the public one the module is the top
// folder; here it is the cli folder.
func TestActionPathsInItsTextsExist(t *testing.T) {
	dir := actionDir(t)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(root, "shared")) {
		root = filepath.Dir(root)
	}
	path := regexp.MustCompile(`(?:codefreex/kestiro/|\bsh )((?:shared/)?integrations/github-action[\w./-]*)`)
	test := regexp.MustCompile("[\\w/]*pkg/codehost[\\w./]*")
	for _, f := range []string{"README.md", "test/run-local.sh"} {
		text := read(t, filepath.Join(dir, filepath.FromSlash(f)))
		found := path.FindAllStringSubmatch(text, -1)
		if len(found) == 0 {
			t.Errorf("%s names no path of the Action", f)
		}
		for _, m := range found {
			if !exists(filepath.Join(root, filepath.FromSlash(m[1]))) {
				t.Errorf("%s names %s, which is not in this repository", f, m[1])
			}
		}
		// Named from the module, so it is right in both repositories.
		for _, p := range test.FindAllString(text, -1) {
			if !exists(filepath.Join("..", "..", filepath.FromSlash(p))) {
				t.Errorf("%s names %s, which is not in the module", f, p)
			}
		}
	}
}

func TestActionHasTheReleaseKeyBuiltIn(t *testing.T) {
	dir := actionDir(t)
	var a struct {
		Inputs map[string]struct {
			Default string `yaml:"default"`
		} `yaml:"inputs"`
	}
	if err := yaml.Unmarshal([]byte(read(t, filepath.Join(dir, "action.yml"))), &a); err != nil {
		t.Fatal(err)
	}
	if got := a.Inputs["public-key"].Default; got != pubkeys.ReleaseBase64() {
		t.Errorf("the default of public-key is %q, want the release key", got)
	}
	m := regexp.MustCompile(`(?m)^RELEASE_PUBLIC_KEY="([^"]+)"`).FindStringSubmatch(read(t, filepath.Join(dir, "scripts", "install.sh")))
	if m == nil || m[1] != pubkeys.ReleaseBase64() {
		t.Errorf("scripts/install.sh does not carry the release key: %q", m)
	}
}

// A changed release can come with a fitting checksums.txt, so the checksum
// alone proves nothing. Whatever is left out or empty, the Action installs
// only what the key signed.
func TestActionRefusesAReleaseWithoutAGoodSignature(t *testing.T) {
	dir := actionDir(t)
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not on PATH")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("there is no release for %s", runtime.GOARCH)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	name := update.ArchiveName("9.9.9", runtime.GOOS, runtime.GOARCH)
	archive := []byte("not a release of ours")
	sums := update.FormatChecksums(map[string]string{name: update.SHA256Hex(archive)})
	other := update.EncodePublicKey(pub)

	for _, tc := range []struct {
		name string
		sig  []byte // nil: the release has no signature
		env  []string
		want string
	}{
		{"signed with another key, no key given", update.SignChecksums(priv, sums), nil, "signature does not match"},
		{"signed with another key, empty key given", update.SignChecksums(priv, sums), []string{"KESTIRO_PUBLIC_KEY="}, "signature does not match"},
		{"signed with another key, release key given", update.SignChecksums(priv, sums), []string{"KESTIRO_PUBLIC_KEY=" + pubkeys.ReleaseBase64()}, "signature does not match"},
		{"no signature", nil, nil, "could not download checksums.txt.sig"},
		{"no signature, own key given", nil, []string{"KESTIRO_PUBLIC_KEY=" + other}, "could not download checksums.txt.sig"},
		{"no openssl", update.SignChecksums(priv, sums), []string{"KESTIRO_OPENSSL=no-such-openssl"}, "openssl is needed"},
		{"an openssl that accepts everything", update.SignChecksums(priv, sums), []string{"KESTIRO_OPENSSL=true"}, "accepts a wrong signature"},
		// The archive is not a real one, so the install stops later, but the
		// signature was good and the log says whose key it was.
		{"own key given", update.SignChecksums(priv, sums), []string{"KESTIRO_PUBLIC_KEY=" + other}, "instead of Kestiro's release key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := exec.Command("openssl", "version").Output(); !strings.HasPrefix(string(out), "OpenSSL 3") && strings.Contains(tc.want, "does not match") {
				t.Skipf("needs OpenSSL 3: %s %v", out, err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b := map[string][]byte{"/" + update.ChecksumsFile: sums, "/" + update.SignatureFile: tc.sig, "/" + name: archive}[r.URL.Path]
				if b == nil {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(b)
			}))
			defer srv.Close()
			tmp := filepath.ToSlash(t.TempDir())
			cmd := exec.Command(sh, filepath.ToSlash(filepath.Join(dir, "scripts", "install.sh")))
			for _, kv := range os.Environ() {
				if k := strings.ToUpper(kv); !strings.HasPrefix(k, "KESTIRO_") && !strings.HasPrefix(k, "GITHUB_") && !strings.HasPrefix(k, "RUNNER_") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			cmd.Env = append(append(cmd.Env, "KESTIRO_VERSION=9.9.9", "KESTIRO_RELEASE_BASE_URL="+srv.URL, "KESTIRO_INSTALL_DIR="+tmp+"/bin", "GITHUB_OUTPUT="+tmp+"/output"), tc.env...)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Errorf("want a stop with %q, got %v\n%s", tc.want, err, out)
			}
			if exists(tmp+"/bin") || exists(tmp+"/output") {
				t.Error("something was installed")
			}
			if tc.want != "instead of Kestiro's release key" && strings.Contains(string(out), "Checksum checked.") {
				t.Errorf("it went on without a good signature:\n%s", out)
			}
		})
	}
}
