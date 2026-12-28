// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/profile"
)

// CI providers `kestiro ci init` can write for.
const (
	ciGitHub    = "github"
	ciGitLab    = "gitlab"
	ciBitbucket = "bitbucket"
)

var ciProviders = []string{ciGitHub, ciGitLab, ciBitbucket}

// ciOptions fill the workflow templates.
type ciOptions struct {
	Branch  string // default branch scanned on push
	FailOn  string // severity that fails the job
	All     bool   // Unconfirmed findings fail it too
	Version string // Kestiro release the job installs ("latest" or x.y.z)
	Profile string // scan profile the job uses, empty for the usual plan
}

// ciFile is one file `kestiro ci init` writes.
type ciFile struct {
	Provider string `json:"provider"`
	Path     string `json:"path"`
	Status   string `json:"status"` // written, replaced, unchanged, printed
	Note     string `json:"note,omitempty"`
	// Content is the file text; filled in for --print so --json users get it.
	Content string `json:"content,omitempty"`
	content []byte
}

func newCICmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ci",
		Short: "Add Kestiro to your CI pipeline",
		Long: `Add a Kestiro scan to GitHub Actions, GitLab CI or Bitbucket Pipelines.

The job installs Kestiro with the install script (which checks the release
signature and checksum), scans every pull or merge request and every push to
your default branch, and fails when a finding at or above the severity you
choose is Likely, Confirmed or reached by untrusted input. The log says how
many others there are.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	cmd.AddCommand(newCIInitCmd(app))
	return cmd
}

func newCIInitCmd(app *App) *cobra.Command {
	var (
		providers []string
		failOn    string
		branch    string
		version   string
		prof      string
		all       bool
		force     bool
		print     bool
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a CI workflow that scans every change",
		Long: `Write a CI workflow that runs "kestiro scan" on every pull or merge
request and on pushes to the default branch.

Files written:
  GitHub     .github/workflows/kestiro.yml (results go to code scanning)
  GitLab     .gitlab/kestiro.gitlab-ci.yml, included from .gitlab-ci.yml
  Bitbucket  bitbucket-pipelines.yml

Kestiro picks the provider from your git remote when --provider is not given.
Existing files are never changed unless you pass --force; when your own
.gitlab-ci.yml or bitbucket-pipelines.yml already exists, Kestiro tells you
the lines to add instead.`,
		Example: `  kestiro ci init
  kestiro ci init --provider github --fail-on critical
  kestiro ci init --profile release
  kestiro ci init --provider gitlab,bitbucket --print`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sev, err := core.ParseSeverity(failOn)
			if err != nil {
				return core.Usage("--fail-on: %v", err)
			}
			dir := app.Project()
			list, err := normaliseProviders(providers)
			if err != nil {
				return err
			}
			if len(list) == 0 {
				p := detectCIProvider(dir)
				if p == "" {
					return core.Usage("cannot tell which CI this project uses. Choose one with --provider github, gitlab or bitbucket")
				}
				list = []string{p}
			}
			if branch == "" {
				branch = defaultBranch(dir)
			}
			if !regexp.MustCompile(`^[A-Za-z0-9._/\-]+$`).MatchString(branch) {
				return core.Usage("--branch %q is not a valid branch name", branch)
			}
			if version == "" {
				version = ciKestiroVersion()
			}
			if version != "latest" && !regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.\-+]*$`).MatchString(version) {
				return core.Usage("--kestiro-version %q is not a release version", version)
			}
			opts := ciOptions{Branch: branch, FailOn: string(sev), All: all, Version: strings.TrimPrefix(version, "v")}
			if prof != "" {
				p, err := profile.Load(cmd.Context(), dir, prof, "")
				if errors.Is(err, profile.ErrNotFound) {
					return core.Usage("there is no scan profile %q. See them with kestiro profile list", prof)
				} else if err != nil {
					return err
				}
				opts.Profile = p.Name
			}
			var files []ciFile
			for _, p := range list {
				// --print never writes, so an existing file of the user's
				// must not stop it: the refusal message itself suggests
				// --print as the way to see the file.
				fs, err := planCIFiles(dir, p, opts, force || print)
				if err != nil {
					return err
				}
				files = append(files, fs...)
			}
			if print {
				for i := range files {
					files[i].Status = "printed"
					files[i].Content = string(files[i].content)
				}
				return app.Print(files, func(w io.Writer) {
					for _, f := range files {
						if f.content == nil {
							if f.Note != "" {
								fmt.Fprintf(w, "# ---- %s ----\n# %s\n\n", f.Path, strings.ReplaceAll(f.Note, "\n", "\n# "))
							}
							continue
						}
						fmt.Fprintf(w, "# ---- %s ----\n%s\n", f.Path, f.content)
					}
				})
			}
			for _, f := range files {
				if f.content == nil || f.Status == "unchanged" {
					continue
				}
				p := filepath.Join(dir, filepath.FromSlash(f.Path))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					return fmt.Errorf("create %s: %w", filepath.Dir(f.Path), err)
				}
				if err := os.WriteFile(p, f.content, 0o644); err != nil {
					return fmt.Errorf("write %s: %w", f.Path, err)
				}
			}
			return app.Print(files, func(w io.Writer) {
				for _, f := range files {
					fmt.Fprintf(w, "%-9s %s\n", f.Status, f.Path)
					if f.Note != "" {
						fmt.Fprintf(w, "          %s\n", strings.ReplaceAll(f.Note, "\n", "\n          "))
					}
				}
				fmt.Fprintf(w, "\nThe job fails on %s findings and above. Commit the files to turn it on.\n", sev)
			})
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&providers, "provider", nil, "github, gitlab or bitbucket (default: from the git remote)")
	f.StringVar(&failOn, "fail-on", "high", "fail the job on findings at or above this severity that are Likely, Confirmed or reached by untrusted input")
	f.BoolVar(&all, "fail-on-unconfirmed", false, "fail the job on Unconfirmed findings at that severity too")
	f.StringVar(&branch, "branch", "", "default branch to scan on push (default: from git)")
	f.StringVar(&prof, "profile", "", "scan profile the job uses (see kestiro profile list)")
	f.StringVar(&version, "kestiro-version", "", "Kestiro release the job installs (default: this version, or latest for development builds)")
	f.BoolVar(&force, "force", false, "replace files Kestiro wrote before, or your own CI file")
	f.BoolVar(&print, "print", false, "print the files instead of writing them")
	return cmd
}

func normaliseProviders(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		p = strings.ToLower(strings.TrimSpace(p))
		switch p {
		case "":
			continue
		case "all":
			for _, x := range ciProviders {
				if !seen[x] {
					seen[x] = true
					out = append(out, x)
				}
			}
			continue
		case ciGitHub, ciGitLab, ciBitbucket:
		default:
			return nil, core.Usage("unknown CI provider %q (use github, gitlab or bitbucket)", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// detectCIProvider looks at the git remote, then at existing CI files.
func detectCIProvider(dir string) string {
	if b, err := os.ReadFile(filepath.Join(dir, ".git", "config")); err == nil {
		s := strings.ToLower(string(b))
		switch {
		case strings.Contains(s, "github.com"):
			return ciGitHub
		case strings.Contains(s, "gitlab"):
			return ciGitLab
		case strings.Contains(s, "bitbucket.org"):
			return ciBitbucket
		}
	}
	switch {
	case exists(filepath.Join(dir, ".github")):
		return ciGitHub
	case exists(filepath.Join(dir, ".gitlab-ci.yml")):
		return ciGitLab
	case exists(filepath.Join(dir, "bitbucket-pipelines.yml")):
		return ciBitbucket
	}
	return ""
}

// defaultBranch reads origin/HEAD, then the current branch, then "main".
func defaultBranch(dir string) string {
	if b, err := os.ReadFile(filepath.Join(dir, ".git", "refs", "remotes", "origin", "HEAD")); err == nil {
		s := strings.TrimSpace(string(b))
		if v, ok := strings.CutPrefix(s, "ref: refs/remotes/origin/"); ok && v != "" {
			return v
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, ".git", "HEAD")); err == nil {
		s := strings.TrimSpace(string(b))
		if v, ok := strings.CutPrefix(s, "ref: refs/heads/"); ok && v != "" {
			return v
		}
	}
	return "main"
}

// ciKestiroVersion pins the job to this release; development builds use latest.
func ciKestiroVersion() string {
	v := strings.TrimPrefix(core.Version, "v")
	if v == "" || strings.Contains(v, "dev") || strings.Contains(v, "test") {
		return "latest"
	}
	return v
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

const ciMarker = "Written by `kestiro ci init`"

// planCIFiles decides what to write for one provider.
func planCIFiles(dir, provider string, o ciOptions, force bool) ([]ciFile, error) {
	render := func(t *template.Template) ([]byte, error) {
		var b bytes.Buffer
		if err := t.Execute(&b, o); err != nil {
			return nil, fmt.Errorf("render %s workflow: %w", provider, err)
		}
		return b.Bytes(), nil
	}
	// own: a file Kestiro fully owns; replaced only if it carries our marker
	// or --force is given.
	own := func(rel string, content []byte) (ciFile, error) {
		f := ciFile{Provider: provider, Path: rel, content: content, Status: "written"}
		old, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		switch {
		case errors.Is(err, os.ErrNotExist):
			return f, nil
		case err != nil:
			return f, fmt.Errorf("read %s: %w", rel, err)
		case bytes.Equal(old, content):
			f.Status = "unchanged"
			return f, nil
		case force:
			f.Status = "replaced"
			return f, nil
		case bytes.Contains(old, []byte(ciMarker)):
			f.Status = "replaced"
			return f, nil
		}
		return f, core.Usage("%s already exists and was not written by Kestiro; pass --force to replace it, or --print to see the file", rel)
	}

	switch provider {
	case ciGitHub:
		c, err := render(tplGitHub)
		if err != nil {
			return nil, err
		}
		f, err := own(".github/workflows/kestiro.yml", c)
		return []ciFile{f}, err

	case ciGitLab:
		c, err := render(tplGitLab)
		if err != nil {
			return nil, err
		}
		job, err := own(".gitlab/kestiro.gitlab-ci.yml", c)
		if err != nil {
			return nil, err
		}
		files := []ciFile{job}
		rootPath := filepath.Join(dir, ".gitlab-ci.yml")
		root, err := os.ReadFile(rootPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			files = append(files, ciFile{Provider: provider, Path: ".gitlab-ci.yml", Status: "written",
				content: []byte("# " + ciMarker + ".\ninclude:\n  - local: .gitlab/kestiro.gitlab-ci.yml\n")})
		case err != nil:
			return nil, fmt.Errorf("read .gitlab-ci.yml: %w", err)
		case gitlabIncludes(root):
			files = append(files, ciFile{Provider: provider, Path: ".gitlab-ci.yml", Status: "unchanged"})
		default:
			files = append(files, ciFile{Provider: provider, Path: ".gitlab-ci.yml", Status: "unchanged",
				Note: "Add this to your .gitlab-ci.yml to run the scan:\ninclude:\n  - local: .gitlab/kestiro.gitlab-ci.yml\n(the job uses the \"test\" stage)"})
		}
		return files, nil

	case ciBitbucket:
		c, err := render(tplBitbucket)
		if err != nil {
			return nil, err
		}
		f, err := own("bitbucket-pipelines.yml", c)
		if err != nil {
			var ee *core.ExitError
			if errors.As(err, &ee) {
				return nil, core.Usage("bitbucket-pipelines.yml already exists. Bitbucket allows one pipelines file, so add the Kestiro step yourself (see it with --print) or pass --force to replace the file")
			}
			return nil, err
		}
		return []ciFile{f}, nil
	}
	return nil, core.Usage("unknown CI provider %q", provider)
}

// gitlabIncludes reports whether the root file already includes our job.
func gitlabIncludes(root []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(root))
	for sc.Scan() {
		if strings.Contains(sc.Text(), ".gitlab/kestiro.gitlab-ci.yml") {
			return true
		}
	}
	return false
}

// installStep is shared shell for every provider: fetch the installer to a
// file, then run it; the installer checks the signature and checksum.
const installStep = `curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh
sh install-kestiro.sh`

var tplFuncs = template.FuncMap{
	"indent": func(n int, s string) string {
		pad := strings.Repeat(" ", n)
		return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
	},
	"install": func() string { return installStep },
	// installList is installStep as YAML list items.
	"installList": func() string { return "- " + strings.ReplaceAll(installStep, "\n", "\n- ") },
}

// Actions of others that the GitHub workflow runs. A tag can be moved to other
// code, so each is named by its full commit id with the version beside it. Our
// own Action uses the same ones (integrations/github-action).
const (
	useCheckout    = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
	useUploadSARIF = "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7"
)

var tplGitHub = template.Must(template.New("github").Funcs(tplFuncs).Parse(`# ` + ciMarker + `.
# Scans every pull request and every push to {{.Branch}} with Kestiro and
# sends the results to GitHub code scanning.
# The job fails on findings at or above "{{.FailOn}}"{{if .All}}.
{{- else}} that are Likely, Confirmed
# or reached by untrusted input. The log says how many others there are; add
# --fail-on-unconfirmed to fail on those too.
{{- end}}
# It also fails when a check could not run, for example because the lists of
# known flaws did not answer. The log says which.
name: Kestiro

on:
  pull_request:
  push:
    branches: ["{{.Branch}}"]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    name: Kestiro scan
    runs-on: ubuntu-latest
    timeout-minutes: 30
    env:
      KESTIRO_VERSION: "{{.Version}}"
      KESTIRO_NO_UPDATE: "1"
    steps:
      - uses: ` + useCheckout + `
      - name: Install Kestiro (checks signature and checksum)
        run: |
{{indent 10 install}}
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"
      - name: Scan
        run: kestiro scan --format sarif --fail-on {{.FailOn}}{{if .All}} --fail-on-unconfirmed{{end}}{{with .Profile}} --profile {{.}}{{end}} > kestiro.sarif
      - name: Upload results to code scanning
        if: always() && hashFiles('kestiro.sarif') != ''
        uses: ` + useUploadSARIF + `
        with:
          sarif_file: kestiro.sarif
          category: kestiro
`))

var tplGitLab = template.Must(template.New("gitlab").Funcs(tplFuncs).Parse(`# ` + ciMarker + `.
# Scans every merge request and every push to the default branch.
# The job fails on findings at or above "{{.FailOn}}"{{if .All}}.
{{- else}} that are Likely, Confirmed
# or reached by untrusted input. The log says how many others there are; add
# --fail-on-unconfirmed to fail on those too.
{{- end}}
# It also fails when a check could not run, for example because the lists of
# known flaws did not answer. The log says which.
kestiro-scan:
  stage: test
  image: alpine:3
  variables:
    KESTIRO_VERSION: "{{.Version}}"
    KESTIRO_NO_UPDATE: "1"
  script:
    - apk add --no-cache curl openssl
{{indent 4 installList}}
    - export PATH="$HOME/.local/bin:$PATH"
    - kestiro scan --format sarif --fail-on {{.FailOn}}{{if .All}} --fail-on-unconfirmed{{end}}{{with .Profile}} --profile {{.}}{{end}} > kestiro.sarif
  artifacts:
    when: always
    paths:
      - kestiro.sarif
    expire_in: 30 days
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
`))

var tplBitbucket = template.Must(template.New("bitbucket").Funcs(tplFuncs).Parse(`# ` + ciMarker + `.
# Scans every pull request and every push to {{.Branch}}.
# The job fails on findings at or above "{{.FailOn}}"{{if .All}}.
{{- else}} that are Likely, Confirmed
# or reached by untrusted input. The log says how many others there are; add
# --fail-on-unconfirmed to fail on those too.
{{- end}}
# It also fails when a check could not run, for example because the lists of
# known flaws did not answer. The log says which.
image: alpine:3

definitions:
  steps:
    - step: &kestiro-scan
        name: Kestiro scan
        script:
          - apk add --no-cache curl openssl
          - export KESTIRO_VERSION="{{.Version}}" KESTIRO_NO_UPDATE=1
{{indent 10 installList}}
          - export PATH="$HOME/.local/bin:$PATH"
          - kestiro scan --format sarif --fail-on {{.FailOn}}{{if .All}} --fail-on-unconfirmed{{end}}{{with .Profile}} --profile {{.}}{{end}} > kestiro.sarif
        artifacts:
          - kestiro.sarif

pipelines:
  pull-requests:
    "**":
      - step: *kestiro-scan
  branches:
    "{{.Branch}}":
      - step: *kestiro-scan
`))
