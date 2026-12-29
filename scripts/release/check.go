// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/update"
)

// checkFolder makes every file of an unsigned release again, from this checkout
// and the programs in binaries/, and compares. The folder may have been built
// on another computer, and the release key must not sign a file that somebody
// changed or added there. It cannot tell whether the programs themselves were
// built from the source: only a build of your own can.
func checkFolder(moduleDir, root string, info releaseInfo, log io.Writer) error {
	if !releaseVersionRE.MatchString(info.Version) || !commitRE.MatchString(info.Commit) {
		return fmt.Errorf("%s has no usable version or commit", infoFile)
	}
	for _, t := range info.targets() {
		if !releaseTarget(t) {
			return fmt.Errorf("%s names the system %q, which has no release", infoFile, t)
		}
	}
	if v := goVersion(moduleDir); v != info.GoVersion {
		return fmt.Errorf("the folder was built with %s and this is %s, so the two cannot be compared. Run this again with GOTOOLCHAIN=%s", info.GoVersion, v, info.GoVersion)
	}
	if info.PublicKey == releasedKey() {
		if err := sameSource(moduleDir, info.SourceCommit); err != nil {
			return err
		}
	}
	// A trial may leave the Linux packages out. A release has them.
	packages, err := filepath.Glob(filepath.Join(root, assetsDir, "*.deb"))
	if err != nil {
		return err
	}
	again, err := os.MkdirTemp("", "kestiro-check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(again)
	fmt.Fprintln(log, "making the files again from this checkout and the programs in "+binariesDir+", to compare them")
	cfg := buildConfig{Version: info.Version, Commit: info.Commit, Date: info.Date, PublicKey: info.PublicKey,
		ModuleDir: moduleDir, OutDir: again, Targets: info.targets(), Extra: archiveExtras,
		GoBuild: func(_ buildConfig, t update.Target, out string) error {
			return copyFile(binaryPath(root, t), out, 0o755)
		}}
	if _, err := assemble(cfg, info.SourceCommit, info.DownloadBase, len(packages) > 0 || info.PublicKey == releasedKey(), io.Discard); err != nil {
		return err
	}
	var wrong []string
	for _, dir := range []string{assetsDir, binariesDir, dockerDir} {
		w, err := differences(root, again, dir)
		if err != nil {
			return err
		}
		wrong = append(wrong, w...)
	}
	notes, err := os.ReadFile(filepath.Join(root, notesFile))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	written, err := os.ReadFile(filepath.Join(moduleDir, filepath.FromSlash(releaseNotes(info.Version))))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if !bytes.Equal(notes, written) {
		wrong = append(wrong, notesFile+" is not "+releaseNotes(info.Version))
	}
	if len(wrong) > 0 {
		return errors.New("nothing was signed, because the folder is not what this checkout and its own programs give:\n  " + strings.Join(wrong, "\n  "))
	}
	fmt.Fprintln(log, "every file is the same")
	return nil
}

func releaseTarget(t update.Target) bool {
	for _, k := range update.Targets {
		if k == t {
			return true
		}
	}
	return false
}

// sameSource stops when a real release is signed from another source than the
// one it names: the comparison would say nothing.
func sameSource(moduleDir, commit string) error {
	if here := publicCommit(moduleDir); here != commit {
		if here == "" {
			here = "none, or one with changes"
		}
		return fmt.Errorf("sign it in a clean checkout of %s at commit %s. The commit here is %s", repoURL, commit, here)
	}
	return nil
}

// A list of parts holds a new random number each time it is written.
var partsNumber = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`)

// differences lists what is changed, missing or added in one folder.
func differences(root, again, dir string) ([]string, error) {
	have, err := filesIn(root, dir)
	if err != nil {
		return nil, err
	}
	want, err := filesIn(again, dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for name := range want {
		if !have[name] {
			out = append(out, name+" is missing")
			continue
		}
		if strings.HasSuffix(name, "/") {
			continue
		}
		a, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(filepath.Join(again, filepath.FromSlash(name)))
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(name, ".spdx.json") || strings.HasSuffix(name, ".cdx.json") {
			a, b = partsNumber.ReplaceAll(a, nil), partsNumber.ReplaceAll(b, nil)
		}
		if !bytes.Equal(a, b) {
			out = append(out, name+" is different")
		}
	}
	for name := range have {
		if !want[name] && !madeByFinish(name) {
			out = append(out, name+" does not belong there")
		}
	}
	sort.Strings(out)
	return out, nil
}

// madeByFinish names the files that finish writes itself, over any older ones.
func madeByFinish(name string) bool {
	switch base := strings.TrimPrefix(name, assetsDir+"/"); {
	case base == update.ChecksumsFile, base == update.SignatureFile:
		return true
	default:
		return regexp.MustCompile(`^kestiro_[0-9A-Za-z.+-]+\.provenance\.dsse\.json$`).MatchString(base)
	}
}

// filesIn lists files and folders (with a slash at the end) under root/dir.
func filesIn(root, dir string) (map[string]bool, error) {
	out := map[string]bool{}
	err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if d.IsDir() {
			name += "/"
		} else if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a plain file", name)
		}
		out[name] = true
		return nil
	})
	return out, err
}
