// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/ed25519"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/sbom"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/update"
)

// Folders inside the release folder.
const (
	assetsDir   = "assets"   // files attached to the GitHub release
	binariesDir = "binaries" // the raw program for each platform
	npmDir      = "npm"      // tarballs for `npm publish`
	channelsDir = "channels" // Homebrew, Scoop, winget, AUR
	dockerDir   = "docker"   // build context for the container image
	infoFile    = "release.json"
	publishFile = "PUBLISH.md"
	notesFile   = "NOTES.md" // text of the GitHub release, from docs/releases
	testKeyFile = "TEST-KEY-DO-NOT-PUBLISH.txt"
)

// releaseInfo is written next to the files so signing can happen later, on
// another machine.
type releaseInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"` // what `kestiro version` shows
	// SourceCommit is the full commit of the public repository that holds this
	// source. Empty for a trial that was built from anything else.
	SourceCommit string    `json:"source_commit,omitempty"`
	Date         time.Time `json:"date"`
	PublicKey    string    `json:"public_key"`
	DownloadBase string    `json:"download_base"`
	GoVersion    string    `json:"go_version"`
	Targets      []string  `json:"targets"`
}

const defaultDownloadBase = "https://github.com/codefreex/kestiro/releases/download/v{version}"

func (i releaseInfo) downloadURL(name string) string {
	return strings.TrimRight(strings.ReplaceAll(i.DownloadBase, "{version}", i.Version), "/") + "/" + name
}

func (i releaseInfo) targets() []update.Target {
	var out []update.Target
	for _, t := range i.Targets {
		o, a, _ := strings.Cut(t, "/")
		out = append(out, update.Target{OS: o, Arch: a})
	}
	return out
}

func (i releaseInfo) has(goos, goarch string) bool {
	for _, t := range i.Targets {
		if t == goos+"/"+goarch {
			return true
		}
	}
	return false
}

// cmdAll builds and signs a complete release:
//
//	release all -version 0.2.0 -key-file <path>       build and sign
//	release all -version 0.2.0 -unsigned              build only (CI)
//	release finish -dir dist -key-file <path>         sign what CI built
func cmdAll(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	var cfg buildConfig
	var date, targets, keyFile, keyEnv, base string
	var unsigned, testKey, noPackages, allowNoConsole bool
	fs.StringVar(&cfg.Version, "version", "", "release version, e.g. 0.2.0 (required)")
	fs.StringVar(&cfg.Commit, "commit", "", "full commit of github.com/codefreex/kestiro that holds exactly this source (default: the commit of this checkout)")
	fs.StringVar(&date, "date", "", "build date, RFC 3339 (default: $SOURCE_DATE_EPOCH or now)")
	fs.StringVar(&cfg.OutDir, "out", "dist", "output folder; must be empty or new")
	fs.StringVar(&cfg.ModuleDir, "module", "", "cli module folder (default: found from the current folder)")
	fs.StringVar(&targets, "targets", "", "comma-separated os/arch list (default: every release target)")
	fs.BoolVar(&cfg.Smoke, "smoke", true, "run the host binary's version command after building")
	fs.StringVar(&keyFile, "key-file", "", "file holding the base64 release private key; it is read, never copied or printed")
	fs.StringVar(&keyEnv, "key-env", "", "environment variable holding the base64 release private key")
	fs.BoolVar(&unsigned, "unsigned", false, "build without signing; run `release finish` with the key later")
	fs.BoolVar(&testKey, "test-key", false, "allow a key that is not Kestiro's published release key; the result is marked as a test and must not be published")
	fs.BoolVar(&noPackages, "skip-packages", false, "do not build deb, rpm and apk packages")
	fs.BoolVar(&allowNoConsole, "allow-no-console", false, "build even when the web console has not been built")
	fs.StringVar(&base, "download-base", defaultDownloadBase, "where the release files will be served from")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	cfg.Version = strings.TrimPrefix(cfg.Version, "v")
	if !releaseVersionRE.MatchString(cfg.Version) {
		return usageError{"-version must be a semantic version such as 0.2.0"}
	}
	if unsigned == (keyFile != "" || keyEnv != "") {
		return usageError{"give the signing key with -key-file (or -key-env), or pass -unsigned to sign later"}
	}
	var err error
	if cfg.Date, err = buildDate(date); err != nil {
		return usageError{err.Error()}
	}
	if cfg.ModuleDir == "" {
		if cfg.ModuleDir, err = findModule(); err != nil {
			return err
		}
	}
	source := cfg.Commit
	if source == "" {
		source = publicCommit(cfg.ModuleDir)
	}
	if fullCommitRE.MatchString(source) {
		cfg.Commit = source[:12]
	} else {
		source = ""
	}
	if cfg.Commit == "" {
		cfg.Commit = gitCommit(cfg.ModuleDir)
	}
	if !commitRE.MatchString(cfg.Commit) {
		return usageError{"-commit may only contain letters, digits, '.', '_' and '-'"}
	}
	if cfg.Targets, err = parseTargets(targets); err != nil {
		return usageError{err.Error()}
	}
	var priv ed25519.PrivateKey
	cfg.PublicKey = pubkeys.ReleaseBase64()
	if !unsigned {
		if priv, err = loadPrivateKey(keyFile, keyEnv); err != nil {
			return err
		}
		if cfg.PublicKey, err = checkReleaseKey(priv, testKey); err != nil {
			return err
		}
	}
	if !allowNoConsole {
		if _, err := os.Stat(filepath.Join(cfg.ModuleDir, "web", "console", "dist", "index.html")); err != nil {
			return errors.New("the web console is not built, so `kestiro ui` would show a placeholder. Build it first: pnpm --filter \"@kestiro/console...\" build")
		}
	}
	notes, err := os.ReadFile(filepath.Join(cfg.ModuleDir, filepath.FromSlash(releaseNotes(cfg.Version))))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	missing := publishable(source, notes, cfg.Version)
	if missing != nil && !unsigned && cfg.PublicKey == releasedKey() {
		return missing
	}
	if err := emptyDir(cfg.OutDir); err != nil {
		return err
	}
	cfg.Extra = archiveExtras
	cfg.GoBuild = goBuild
	info, err := assemble(cfg, source, base, !noPackages, stdout)
	if err != nil {
		return err
	}
	if len(notes) > 0 {
		if err := os.WriteFile(filepath.Join(cfg.OutDir, notesFile), notes, 0o644); err != nil {
			return err
		}
	}
	if unsigned && missing != nil {
		fmt.Fprintf(stdout, "\nbuilt %s, not signed. This is a trial: %v.\n", info.Version, missing)
		return nil
	}
	if unsigned {
		fmt.Fprintf(stdout, "\nbuilt %s, not signed. Sign it with: scripts/release finish -dir %s -key-file <path to the release key>\n", info.Version, cfg.OutDir)
		return nil
	}
	return finish(cfg.ModuleDir, cfg.OutDir, info, priv, stdout)
}

// cmdFinish signs a release built with -unsigned, perhaps on another computer.
func cmdFinish(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	dir := fs.String("dir", "dist", "release folder made by `release all -unsigned`")
	module := fs.String("module", "", "cli module folder (default: found from the current folder)")
	keyFile := fs.String("key-file", "", "file holding the base64 release private key; it is read, never copied or printed")
	keyEnv := fs.String("key-env", "", "environment variable holding the base64 release private key")
	testKey := fs.Bool("test-key", false, "allow a key that is not Kestiro's published release key")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	priv, err := loadPrivateKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	if _, err := checkReleaseKey(priv, *testKey); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(*dir, infoFile))
	if err != nil {
		return err
	}
	var info releaseInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return fmt.Errorf("%s: %w", infoFile, err)
	}
	if *module == "" {
		if *module, err = findModule(); err != nil {
			return err
		}
	}
	if err := signable(*dir, info, priv.Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	if err := checkFolder(*module, *dir, info, stdout); err != nil {
		return err
	}
	return finish(*module, *dir, info, priv, stdout)
}

// releaseNotes is where the text of a release is written before it is built.
func releaseNotes(version string) string { return "docs/releases/" + version + ".md" }

// publishable says what a release still needs before it can be signed with the
// published key: people must be able to find its source and read what it is.
func publishable(sourceCommit string, notes []byte, version string) error {
	if !fullCommitRE.MatchString(sourceCommit) {
		return errors.New("it does not name the commit of " + repoURL + " that it was built from, so nobody could compare the two. Build it in a clean checkout of that repository, or give its full commit with -commit")
	}
	if len(notes) == 0 {
		return errors.New("there are no release notes. Write " + releaseNotes(version) + " and build again")
	}
	return nil
}

// checkReleaseKey returns the public half. Anything but the published key
// needs -test-key, so a wrong file cannot produce a release nobody can check.
func checkReleaseKey(priv ed25519.PrivateKey, testKey bool) (string, error) {
	pub := update.EncodePublicKey(priv.Public().(ed25519.PublicKey))
	if pub != pubkeys.ReleaseBase64() && !testKey {
		return "", fmt.Errorf("this key is not Kestiro's published release key (%s). For a trial run with a throwaway key, add -test-key", pubkeys.ReleaseFingerprint)
	}
	return pub, nil
}

// archiveExtras go next to the program in every archive.
var archiveExtras = []string{"LICENSE", "NOTICE", "THIRD_PARTY_LICENSES", "README.md"}

func emptyDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(ents) > 0 {
		return fmt.Errorf("%s is not empty; use a new folder so files from an older release cannot be mixed in", dir)
	}
	return os.MkdirAll(dir, 0o755)
}

// assemble builds everything that does not need the private key.
func assemble(cfg buildConfig, sourceCommit, base string, packages bool, log io.Writer) (releaseInfo, error) {
	root := cfg.OutDir
	info := releaseInfo{Version: cfg.Version, Commit: cfg.Commit, SourceCommit: sourceCommit, Date: cfg.Date, PublicKey: cfg.PublicKey, DownloadBase: base, GoVersion: goVersion(cfg.ModuleDir)}
	for _, t := range cfg.Targets {
		info.Targets = append(info.Targets, t.String())
	}
	assets := filepath.Join(root, assetsDir)
	for _, d := range []string{assets, filepath.Join(root, binariesDir)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return info, err
		}
	}
	// Keep every program: the packages, npm and the container image use it.
	compile := cfg.GoBuild
	cfg.GoBuild = func(c buildConfig, t update.Target, out string) error {
		if err := compile(c, t, out); err != nil {
			return err
		}
		return copyFile(out, binaryPath(root, t), 0o755)
	}
	cfg.OutDir = assets
	if _, err := build(cfg, log); err != nil {
		return info, err
	}
	// build writes a checksums.txt for the archives alone; finish writes the
	// real one over every asset.
	if err := os.Remove(filepath.Join(assets, update.ChecksumsFile)); err != nil {
		return info, err
	}
	for _, name := range []string{"install.sh", "install.ps1"} {
		b, err := os.ReadFile(filepath.Join(cfg.ModuleDir, "install", name))
		if err != nil {
			return info, err
		}
		if b, err = Stamp(b, cfg.PublicKey); err != nil {
			return info, fmt.Errorf("%s: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(assets, name), b, 0o755); err != nil {
			return info, err
		}
	}
	fmt.Fprintln(log, "writing the software bill of materials")
	if err := writeSBOMs(cfg.ModuleDir, root, info); err != nil {
		return info, err
	}
	if packages {
		if err := linuxPackages(cfg.ModuleDir, root, info, log); err != nil {
			return info, err
		}
	}
	if err := dockerContext(cfg.ModuleDir, root, info); err != nil {
		return info, err
	}
	b, _ := json.MarshalIndent(info, "", "  ")
	return info, os.WriteFile(filepath.Join(root, infoFile), append(b, '\n'), 0o644)
}

func binaryPath(root string, t update.Target) string {
	return filepath.Join(root, binariesDir, t.OS+"_"+t.Arch, update.BinaryName(t.OS))
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func goVersion(dir string) string {
	cmd := exec.Command("go", "env", "GOVERSION")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return runtime.Version()
	}
	return strings.TrimSpace(string(out))
}

// ---- SBOM ----

func writeSBOMs(moduleDir, root string, info releaseInfo) error {
	pkgs, err := shippedPackages(moduleDir, root, info)
	if err != nil {
		return err
	}
	doc := sbom.New("kestiro", info.Version, pkgs, nil, info.Version, info.Date)
	doc.ProjectLicense = "Apache-2.0"
	for ext, f := range map[string]sbom.Format{"spdx.json": "spdx", "cdx.json": "cyclonedx"} {
		b, err := doc.Write(f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, assetsDir, "kestiro_"+info.Version+"."+ext), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// shippedPackages lists what is really in the programs: Go modules from the
// build information inside each binary, and the web packages in the console
// from THIRD_PARTY_LICENSES (written by scripts/notices, checked in CI).
func shippedPackages(moduleDir, root string, info releaseInfo) ([]deps.Package, error) {
	notices, err := os.ReadFile(filepath.Join(moduleDir, "THIRD_PARTY_LICENSES"))
	if err != nil {
		return nil, err
	}
	goLic, web := parseNotices(string(notices))
	seen := map[string]bool{}
	var out []deps.Package
	for _, t := range info.targets() {
		bi, err := buildinfo.ReadFile(binaryPath(root, t))
		if err != nil {
			return nil, fmt.Errorf("read build information of the %s program: %w", t, err)
		}
		for _, m := range bi.Deps {
			if m.Replace != nil {
				m = m.Replace
			}
			if seen[m.Path+"@"+m.Version] {
				continue
			}
			seen[m.Path+"@"+m.Version] = true
			lic, ok := goLic[m.Path+"@"+m.Version]
			if !ok {
				return nil, fmt.Errorf("%s %s is in the %s program but not in THIRD_PARTY_LICENSES; run scripts/notices -write", m.Path, m.Version, t)
			}
			out = append(out, deps.Package{Ecosystem: deps.Go, Name: m.Path, Version: m.Version, License: lic, File: "go.mod", Direct: true})
		}
	}
	if len(web) == 0 {
		return nil, errors.New("THIRD_PARTY_LICENSES lists no web packages; run scripts/notices -write")
	}
	return append(out, web...), nil
}

var noticeLine = regexp.MustCompile(`^  (\S+) (.+?)  (\S.*?)  (?:\[\d+\] ?)+$`)

func parseNotices(s string) (goLic map[string]string, web []deps.Package) {
	goLic = map[string]string{}
	section := ""
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "Go modules compiled"):
			section = "go"
		case strings.HasPrefix(line, "Web packages"), line == "Fonts":
			section = "web"
		case line == "Licence texts":
			return goLic, web
		}
		m := noticeLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		lic := strings.ReplaceAll(strings.ReplaceAll(m[3], " and PublicDomain", ""), " and ", " AND ")
		if section == "go" {
			goLic[m[1]+"@"+m[2]] = lic
			continue
		}
		for _, v := range strings.Split(m[2], ", ") {
			web = append(web, deps.Package{Ecosystem: deps.NPM, Name: m[1], Version: v, License: lic, File: "pnpm-lock.yaml", Direct: true})
		}
	}
	return goLic, web
}

// sortedAssets lists the release assets, without the checksum files.
func sortedAssets(root string) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(root, assetsDir))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.IsDir() || e.Name() == update.ChecksumsFile || e.Name() == update.SignatureFile {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}
