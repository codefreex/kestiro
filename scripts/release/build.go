// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/update"
)

const modulePath = "github.com/codefreex/kestiro"

// buildConfig is everything one release build needs.
type buildConfig struct {
	Version   string
	Commit    string
	Date      time.Time
	PublicKey string
	ModuleDir string
	OutDir    string
	Targets   []update.Target
	// Extra files packed next to the binary (relative to ModuleDir).
	Extra []string
	// Smoke runs the binary for the host platform after building.
	Smoke bool
	// GoBuild compiles one target; replaced in tests.
	GoBuild func(cfg buildConfig, t update.Target, out string) error
}

func cmdBuild(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	var cfg buildConfig
	var date, targets string
	fs.StringVar(&cfg.Version, "version", "", "release version, e.g. 0.2.0 (required)")
	fs.StringVar(&cfg.Commit, "commit", "", "commit id (default: git rev-parse --short HEAD)")
	fs.StringVar(&date, "date", "", "build date, RFC 3339 (default: $SOURCE_DATE_EPOCH or now)")
	fs.StringVar(&cfg.PublicKey, "pubkey", os.Getenv("KESTIRO_RELEASE_PUBLIC_KEY"), "base64 release public key built into the binary")
	fs.StringVar(&cfg.OutDir, "out", "dist", "output folder")
	fs.StringVar(&cfg.ModuleDir, "module", "", "cli module folder (default: found from the current folder)")
	fs.StringVar(&targets, "targets", "", "comma-separated os/arch list (default: every release target)")
	fs.BoolVar(&cfg.Smoke, "smoke", true, "run the host binary's version command after building")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if cfg.Version == "" {
		return usageError{"-version is required"}
	}
	cfg.Version = strings.TrimPrefix(cfg.Version, "v")
	if !releaseVersionRE.MatchString(cfg.Version) {
		return usageError{"-version must be a semantic version such as 0.2.0"}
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
	if cfg.Commit == "" {
		cfg.Commit = gitCommit(cfg.ModuleDir)
	}
	if !commitRE.MatchString(cfg.Commit) {
		return usageError{"-commit may only contain letters, digits, '.', '_' and '-'"}
	}
	if cfg.PublicKey != "" {
		if _, err := update.ParsePublicKey(cfg.PublicKey); err != nil {
			return usageError{err.Error()}
		}
	}
	if cfg.Targets, err = parseTargets(targets); err != nil {
		return usageError{err.Error()}
	}
	cfg.Extra = archiveExtras
	cfg.GoBuild = goBuild
	sums, err := build(cfg, stdout)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %d archives and %s to %s\n", len(sums), update.ChecksumsFile, cfg.OutDir)
	if cfg.PublicKey == "" {
		fmt.Fprintln(stdout, "note: no -pubkey given; these binaries cannot update themselves")
	}
	return nil
}

// releaseVersionRE is a semantic version without the "v". It is strict on
// purpose: the version is spliced into -ldflags and archive names, so a
// space or quote in it could add linker flags (another update.PublicKey).
var releaseVersionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$`)

// commitRE limits -commit for the same reason.
var commitRE = regexp.MustCompile(`^[0-9A-Za-z._\-]{1,64}$`)

func buildDate(s string) (time.Time, error) {
	if s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, fmt.Errorf("-date must be RFC 3339: %w", err)
		}
		return t.UTC(), nil
	}
	if e := os.Getenv("SOURCE_DATE_EPOCH"); e != "" {
		n, err := strconv.ParseInt(e, 10, 64)
		if err != nil {
			return time.Time{}, errors.New("SOURCE_DATE_EPOCH is not a number")
		}
		return time.Unix(n, 0).UTC(), nil
	}
	return time.Now().UTC().Truncate(time.Second), nil
}

func parseTargets(s string) ([]update.Target, error) {
	if s == "" {
		return update.Targets, nil
	}
	var out []update.Target
	for _, p := range strings.Split(s, ",") {
		o, a, ok := strings.Cut(strings.TrimSpace(p), "/")
		if !ok || o == "" || a == "" {
			return nil, fmt.Errorf("target %q is not os/arch", p)
		}
		out = append(out, update.Target{OS: o, Arch: a})
	}
	return out, nil
}

func findModule() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && strings.Contains(string(b), "module "+modulePath+"\n") {
			return dir, nil
		}
		if c := filepath.Join(dir, "cli"); dirHasModule(c) {
			return c, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("cannot find the cli module; run from inside cli/ or pass -module")
		}
		dir = parent
	}
}

func dirHasModule(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	return err == nil && strings.Contains(string(b), "module "+modulePath+"\n")
}

func gitCommit(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--short=12", "HEAD").Output()
	if err != nil {
		return "none"
	}
	return strings.TrimSpace(string(out))
}

// fullCommitRE is a commit that names one state of the source and no other: 40
// characters, or 64 in a repository with SHA-256, like the public one.
var fullCommitRE = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// publicCommit is the full commit of a checkout of the public repository, or
// "" when dir is something else: a folder inside another repository, a copy
// without git, or a checkout with changes that are in no commit.
func publicCommit(dir string) string {
	git := func(args ...string) (string, bool) {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
		return strings.TrimSpace(string(out)), err == nil
	}
	if prefix, ok := git("rev-parse", "--show-prefix"); !ok || prefix != "" {
		return ""
	}
	if changed, ok := git("status", "--porcelain"); !ok || changed != "" {
		return ""
	}
	head, _ := git("rev-parse", "HEAD")
	if !fullCommitRE.MatchString(head) {
		return ""
	}
	return head
}

// ldflags builds the -ldflags value that stamps version information.
func ldflags(cfg buildConfig) string {
	f := []string{
		"-s", "-w",
		"-X", modulePath + "/pkg/core.Version=" + cfg.Version,
		"-X", modulePath + "/pkg/core.Commit=" + cfg.Commit,
		"-X", modulePath + "/pkg/core.BuildDate=" + cfg.Date.Format(time.RFC3339),
	}
	if cfg.PublicKey != "" {
		f = append(f, "-X", modulePath+"/pkg/update.PublicKey="+cfg.PublicKey)
	}
	return strings.Join(f, " ")
}

// goBuild compiles one program. The same source gives the same bytes in every
// folder: no paths, nothing from a surrounding workspace, and only the commit
// that ldflags names.
func goBuild(cfg buildConfig, t update.Target, out string) error {
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags(cfg), "-o", out, "./cmd/kestiro")
	cmd.Dir = cfg.ModuleDir
	cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0", "GOOS="+t.OS, "GOARCH="+t.Arch)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s: %w", t, err)
	}
	return nil
}

// build compiles and packages every target, then writes checksums.txt.
func build(cfg buildConfig, log io.Writer) (map[string]string, error) {
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "kestiro-release-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	sums := map[string]string{}
	for _, t := range cfg.Targets {
		bin := filepath.Join(work, t.OS+"_"+t.Arch, update.BinaryName(t.OS))
		fmt.Fprintf(log, "building %s\n", t)
		if err := cfg.GoBuild(cfg, t, bin); err != nil {
			return nil, err
		}
		if cfg.Smoke && t.OS == runtime.GOOS && t.Arch == runtime.GOARCH {
			if err := smoke(bin, cfg.Version); err != nil {
				return nil, fmt.Errorf("smoke test %s: %w", t, err)
			}
			fmt.Fprintf(log, "smoke test %s passed\n", t)
		}
		files := []archiveFile{{Name: update.BinaryName(t.OS), Path: bin, Mode: 0o755}}
		for _, x := range cfg.Extra {
			files = append(files, archiveFile{Name: filepath.Base(x), Path: filepath.Join(cfg.ModuleDir, x), Mode: 0o644})
		}
		data, err := packArchive(t.OS, files, cfg.Date)
		if err != nil {
			return nil, fmt.Errorf("package %s: %w", t, err)
		}
		name := update.ArchiveName(cfg.Version, t.OS, t.Arch)
		if err := os.WriteFile(filepath.Join(cfg.OutDir, name), data, 0o644); err != nil {
			return nil, err
		}
		sums[name] = update.SHA256Hex(data)
	}
	if err := os.WriteFile(filepath.Join(cfg.OutDir, update.ChecksumsFile), update.FormatChecksums(sums), 0o644); err != nil {
		return nil, err
	}
	return sums, nil
}

func smoke(bin, version string) error {
	out, err := exec.Command(bin, "version", "--json").Output()
	if err != nil {
		return err
	}
	if !bytes.Contains(out, []byte(`"version": "`+version+`"`)) {
		return fmt.Errorf("version output does not show %s: %s", version, out)
	}
	return nil
}

type archiveFile struct {
	Name string
	Path string
	Mode int64
}

// packArchive writes a reproducible archive: fixed times, no owner names,
// files in the given order. zip for Windows, tar.gz elsewhere.
func packArchive(goos string, files []archiveFile, mtime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		for _, f := range files {
			data, err := os.ReadFile(f.Path)
			if err != nil {
				return nil, err
			}
			h := &zip.FileHeader{Name: f.Name, Method: zip.Deflate, Modified: mtime}
			h.SetMode(os.FileMode(f.Mode))
			w, err := zw.CreateHeader(h)
			if err != nil {
				return nil, err
			}
			if _, err := w.Write(data); err != nil {
				return nil, err
			}
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	for _, f := range files {
		data, err := os.ReadFile(f.Path)
		if err != nil {
			return nil, err
		}
		h := &tar.Header{Name: f.Name, Mode: f.Mode, Size: int64(len(data)), ModTime: mtime, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
