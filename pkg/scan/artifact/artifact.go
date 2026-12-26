// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package artifact unpacks a built package or image (npm .tgz, .tar,
// .tar.gz, .zip, .jar, .whl, .nupkg, container image tar) without running
// anything, so the normal scan can read it, and checks what only a built
// artifact can show: install scripts, setuid files, prebuilt programs in
// packages that should hold source, and world-writable files.
//
// Extraction is defensive: entries with ".." or absolute paths are
// refused, links and device files are skipped, setuid and setgid bits are
// dropped (and reported), and file count, file size, total size and the
// expansion ratio are capped.
package artifact

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/codefreex/kestiro/pkg/binary/triage"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// Limits caps extraction.
type Limits struct {
	MaxEntries int
	MaxFile    int64
	MaxTotal   int64
	// MaxRatio is the most the unpacked size may exceed the artifact size.
	MaxRatio int64
}

// DefaultLimits are used when a field is zero.
var DefaultLimits = Limits{MaxEntries: 200000, MaxFile: 256 << 20, MaxTotal: 2 << 30, MaxRatio: 200}

// Type of artifact.
const (
	TypeNPM   = "npm package"
	TypeWheel = "Python wheel"
	TypeSdist = "Python source package"
	TypeJar   = "Java archive"
	TypeNuGet = "NuGet package"
	TypeImage = "container image"
	TypeTar   = "tar archive"
	TypeZip   = "zip archive"
)

// Report is what extraction saw.
type Report struct {
	File     string           `json:"file"`
	Type     string           `json:"type"`
	SHA256   string           `json:"sha256"`
	Dir      string           `json:"dir"`
	Files    int              `json:"files"`
	Bytes    int64            `json:"bytes"`
	Layers   int              `json:"layers,omitempty"`
	Skipped  []string         `json:"skipped,omitempty"`
	Setuid   []string         `json:"setuid,omitempty"`
	Writable []string         `json:"world_writable,omitempty"`
	Programs []string         `json:"programs,omitempty"`
	Notes    []string         `json:"notes,omitempty"`
	Findings []findings.Input `json:"-"`
}

// ErrUnknownType is returned for files that are not a supported archive.
var ErrUnknownType = errors.New("not a package or archive Kestiro can unpack (tar, tar.gz, tgz, zip, jar, whl, nupkg or a container image tar)")

type extractor struct {
	l       Limits
	dest    string
	rep     *Report
	written int64
	srcSize int64
	modes   map[string]int64 // rel path -> mode bits from the archive
}

func (x *extractor) skip(format string, a ...any) {
	if len(x.rep.Skipped) < 50 {
		x.rep.Skipped = append(x.rep.Skipped, fmt.Sprintf(format, a...))
	}
}

// clean returns a safe relative path for an archive entry, or "" when the
// entry must be refused.
func clean(name string) string {
	n := strings.ReplaceAll(name, "\\", "/")
	if n == "" || strings.HasPrefix(n, "/") || (len(n) > 1 && n[1] == ':') {
		return ""
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return ""
		}
	}
	c := path.Clean(n)
	if c == "." || strings.HasPrefix(c, "../") {
		return ""
	}
	return c
}

func (x *extractor) write(rel string, mode int64, r io.Reader, size int64) error {
	if x.rep.Files >= x.l.MaxEntries {
		return fmt.Errorf("the artifact holds more than %d files", x.l.MaxEntries)
	}
	if size > x.l.MaxFile {
		x.skip("%s (larger than %d MB)", rel, x.l.MaxFile>>20)
		return nil
	}
	if x.written+size > x.l.MaxTotal {
		return fmt.Errorf("the artifact unpacks to more than %d MB", x.l.MaxTotal>>20)
	}
	target := filepath.Join(x.dest, filepath.FromSlash(rel))
	if !strings.HasPrefix(target, x.dest+string(os.PathSeparator)) {
		x.skip("%s (outside the folder)", rel)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	// Links were refused, but an earlier entry may have become a folder.
	if fi, err := os.Lstat(target); err == nil && (fi.IsDir() || fi.Mode()&os.ModeSymlink != 0) {
		x.skip("%s (clashes with a folder)", rel)
		return nil
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, x.l.MaxFile+1))
	cerr := f.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	x.written += n
	if x.srcSize > 0 && x.written > x.srcSize*x.l.MaxRatio && x.written > 64<<20 {
		return fmt.Errorf("the artifact expands more than %d times its size, which looks like a decompression bomb", x.l.MaxRatio)
	}
	x.rep.Files++
	x.rep.Bytes = x.written
	x.modes[rel] = mode
	if mode&0o6000 != 0 {
		x.rep.Setuid = appendCap(x.rep.Setuid, rel)
	}
	if mode&0o002 != 0 {
		x.rep.Writable = appendCap(x.rep.Writable, rel)
	}
	return nil
}

func appendCap(s []string, v string) []string {
	if len(s) < 200 {
		return append(s, v)
	}
	return s
}

// Extract unpacks file into dest (which must not exist or be empty) and
// runs the artifact checks.
func Extract(ctx context.Context, file, dest string, l Limits) (*Report, error) {
	if l.MaxEntries == 0 {
		l.MaxEntries = DefaultLimits.MaxEntries
	}
	if l.MaxFile == 0 {
		l.MaxFile = DefaultLimits.MaxFile
	}
	if l.MaxTotal == 0 {
		l.MaxTotal = DefaultLimits.MaxTotal
	}
	if l.MaxRatio == 0 {
		l.MaxRatio = DefaultLimits.MaxRatio
	}
	fi, err := os.Stat(file)
	if err != nil {
		return nil, core.Usage("the artifact %s does not exist", file)
	}
	if fi.IsDir() {
		return nil, core.Usage("%s is a folder; scan it directly with kestiro scan %s", file, file)
	}
	sum, err := fileSHA(file)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dest)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	rep := &Report{File: filepath.Base(file), SHA256: sum, Dir: abs}
	x := &extractor{l: l, dest: abs, rep: rep, srcSize: fi.Size(), modes: map[string]int64{}}
	head := make([]byte, 512)
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(bufio.NewReader(f))
		if err != nil {
			return nil, fmt.Errorf("read the compressed artifact: %w", err)
		}
		err = x.tar(ctx, gz, "")
		gz.Close()
		if err != nil {
			return nil, err
		}
		rep.Type = TypeTar
	case bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06")):
		if err := x.zip(ctx, f, fi.Size()); err != nil {
			return nil, err
		}
		rep.Type = TypeZip
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		if err := x.tar(ctx, f, ""); err != nil {
			return nil, err
		}
		rep.Type = TypeTar
	default:
		return nil, ErrUnknownType
	}
	if err := x.layers(ctx); err != nil {
		return nil, err
	}
	rep.Type = detectType(abs, rep.Type, file)
	check(rep, x.modes)
	return rep, nil
}

func (x *extractor) tar(ctx context.Context, r io.Reader, prefix string) error {
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read the archive: %w", err)
		}
		rel := clean(h.Name)
		if rel == "" {
			x.skip("%s (unsafe path)", h.Name)
			continue
		}
		if prefix != "" {
			rel = path.Join(prefix, rel)
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if err := x.write(rel, h.Mode, tr, h.Size); err != nil {
				return err
			}
		case tar.TypeDir:
		case tar.TypeSymlink, tar.TypeLink:
			x.skip("%s (link)", rel)
		default:
			x.skip("%s (special file)", rel)
		}
	}
}

func (x *extractor) zip(ctx context.Context, r io.ReaderAt, size int64) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("read the zip artifact: %w", err)
	}
	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel := clean(zf.Name)
		if rel == "" {
			x.skip("%s (unsafe path)", zf.Name)
			continue
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Mode()&os.ModeSymlink != 0 || !zf.Mode().IsRegular() {
			x.skip("%s (link or special file)", rel)
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			x.skip("%s (%v)", rel, err)
			continue
		}
		mode := int64(zf.Mode().Perm())
		if zf.Mode()&os.ModeSetuid != 0 {
			mode |= 0o4000
		}
		if zf.Mode()&os.ModeSetgid != 0 {
			mode |= 0o2000
		}
		err = x.write(rel, mode, rc, int64(zf.UncompressedSize64))
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// layers unpacks the layers of a container image tar (docker save or OCI
// layout) into rootfs/, in order, applying whiteout files.
func (x *extractor) layers(ctx context.Context) error {
	var layerPaths []string
	if b, err := os.ReadFile(filepath.Join(x.dest, "manifest.json")); err == nil {
		var m []struct {
			Layers []string `json:"Layers"`
		}
		if json.Unmarshal(b, &m) == nil && len(m) > 0 {
			layerPaths = m[0].Layers
		}
	}
	if len(layerPaths) == 0 {
		if b, err := os.ReadFile(filepath.Join(x.dest, "index.json")); err == nil && (bytes.Contains(b, []byte("application/vnd.oci.image")) || bytes.Contains(b, []byte("application/vnd.docker.distribution"))) {
			layerPaths = ociLayers(x.dest)
		}
	}
	if len(layerPaths) == 0 {
		return nil
	}
	x.rep.Notes = append(x.rep.Notes, fmt.Sprintf("Container image with %d layers; their files are under rootfs/.", len(layerPaths)))
	for _, lp := range layerPaths {
		rel := clean(lp)
		if rel == "" {
			continue
		}
		p := filepath.Join(x.dest, filepath.FromSlash(rel))
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		var r io.Reader = bufio.NewReader(f)
		done := func() { f.Close() }
		peek, _ := r.(*bufio.Reader).Peek(4)
		switch {
		case bytes.HasPrefix(peek, []byte{0x1f, 0x8b}):
			gz, err := gzip.NewReader(r)
			if err != nil {
				x.skip("%s (this layer cannot be unpacked: %v)", rel, err)
				f.Close()
				continue
			}
			r = gz
		case bytes.Equal(peek, []byte{0x28, 0xb5, 0x2f, 0xfd}):
			z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(256<<20))
			if err != nil {
				x.skip("%s (this layer cannot be unpacked: %v)", rel, err)
				f.Close()
				continue
			}
			r, done = z, func() { z.Close(); f.Close() }
		}
		err = x.layer(ctx, r)
		done()
		if err != nil {
			return err
		}
		x.rep.Layers++
		_ = os.Remove(p)
		delete(x.modes, rel)
		x.rep.Files--
	}
	return nil
}

// layer applies one image layer onto rootfs/.
func (x *extractor) layer(ctx context.Context, r io.Reader) error {
	tr := tar.NewReader(r)
	added := map[string]bool{} // files of this layer, which a whiteout does not touch
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read an image layer: %w", err)
		}
		rel := clean(h.Name)
		if rel == "" {
			continue
		}
		base := path.Base(rel)
		if base == ".wh..wh..opq" { // the folder of the layers below is hidden
			x.hide(path.Join("rootfs", path.Dir(rel)), added)
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			gone := path.Join("rootfs", path.Dir(rel), strings.TrimPrefix(base, ".wh."))
			_ = os.RemoveAll(filepath.Join(x.dest, filepath.FromSlash(gone)))
			continue
		}
		rel = path.Join("rootfs", rel)
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if err := x.write(rel, h.Mode, tr, h.Size); err != nil {
				return err
			}
			added[rel] = true
		case tar.TypeDir:
		default:
			// Links and devices are normal in images; they are not followed.
			// One that takes the place of a file hides that file.
			if p := filepath.Join(x.dest, filepath.FromSlash(rel)); !added[rel] {
				if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
					_ = os.Remove(p)
				}
			}
		}
	}
}

// hide removes what lower layers put into a folder.
func (x *extractor) hide(dir string, added map[string]bool) {
	_ = filepath.WalkDir(filepath.Join(x.dest, filepath.FromSlash(dir)), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if rel, err := filepath.Rel(x.dest, p); err == nil && !added[filepath.ToSlash(rel)] {
			_ = os.Remove(p)
		}
		return nil
	})
}

var digestRe = regexp.MustCompile(`^[a-z0-9]+:[0-9a-f]{32,128}$`)

// ociLayers returns the layers of the image that an OCI layout holds. An
// index can point to another index, which lists the image for several kinds
// of machine and records about the build; the one for Linux on amd64 is
// taken, or else the first image.
func ociLayers(dest string) []string {
	type manifest struct {
		Manifests []struct {
			Digest   string `json:"digest"`
			Platform struct {
				OS   string `json:"os"`
				Arch string `json:"architecture"`
			} `json:"platform"`
		} `json:"manifests"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	file := "index.json"
	for range 4 {
		b, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(file)))
		var m manifest
		if err != nil || json.Unmarshal(b, &m) != nil {
			return nil
		}
		if len(m.Manifests) == 0 {
			var out []string
			for _, l := range m.Layers {
				if digestRe.MatchString(l.Digest) {
					out = append(out, "blobs/"+strings.Replace(l.Digest, ":", "/", 1))
				}
			}
			return out
		}
		next := ""
		for _, e := range m.Manifests {
			blob := "blobs/" + strings.Replace(e.Digest, ":", "/", 1)
			if !digestRe.MatchString(e.Digest) || e.Platform.OS == "unknown" || !exists(filepath.Join(dest, filepath.FromSlash(blob))) {
				continue // a record about the build, or a machine that was not saved
			}
			if next == "" || e.Platform.OS == "linux" && e.Platform.Arch == "amd64" {
				next = blob
			}
		}
		if next == "" {
			return nil
		}
		file = next
	}
	return nil
}

func fileSHA(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func detectType(dir, base, file string) string {
	lower := strings.ToLower(file)
	switch {
	case exists(filepath.Join(dir, "rootfs")):
		return TypeImage
	case exists(filepath.Join(dir, "package", "package.json")):
		return TypeNPM
	case strings.HasSuffix(lower, ".whl"):
		return TypeWheel
	case strings.HasSuffix(lower, ".jar") || strings.HasSuffix(lower, ".war") || exists(filepath.Join(dir, "META-INF", "MANIFEST.MF")):
		return TypeJar
	case strings.HasSuffix(lower, ".nupkg"):
		return TypeNuGet
	}
	if ents, err := os.ReadDir(dir); err == nil && len(ents) == 1 && ents[0].IsDir() {
		if exists(filepath.Join(dir, ents[0].Name(), "PKG-INFO")) || exists(filepath.Join(dir, ents[0].Name(), "setup.py")) {
			return TypeSdist
		}
	}
	return base
}

// check runs the artifact-only checks and fills rep.Findings.
func check(rep *Report, modes map[string]int64) {
	add := func(rule, cwe, title, desc, file string, sev core.Severity) {
		kind := "deps"
		if rule == "setuid-file" || rule == "world-writable" {
			kind = "config"
		}
		rep.Findings = append(rep.Findings, findings.Input{
			Finding: core.Finding{Kind: kind, RuleID: "artifact/" + rule, CWE: cwe, Title: title, Description: desc,
				Severity: sev, Label: core.LabelLead, Status: core.StatusOpen, Confidence: 0.6, Location: core.Location{File: file, StartLine: 1}},
			Source: "kestiro scan --artifact",
		})
	}
	// npm install scripts.
	pkgJSON := filepath.Join(rep.Dir, "package", "package.json")
	if b, err := os.ReadFile(pkgJSON); err == nil {
		var pj struct {
			Scripts map[string]string `json:"scripts"`
		}
		if json.Unmarshal(b, &pj) == nil {
			for _, k := range []string{"preinstall", "install", "postinstall", "prepare"} {
				if v, ok := pj.Scripts[k]; ok {
					add("npm-install-script", "CWE-829", "The package runs a "+k+" script when it is installed",
						fmt.Sprintf("Installing this package runs %q on the installing machine. Check what it does before installing.", clip(v, 200)),
						"package/package.json", core.SevMedium)
				}
			}
		}
	}
	isImage := rep.Type == TypeImage
	var rels []string
	for rel := range modes {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		base := path.Base(rel)
		switch {
		case strings.HasSuffix(base, ".pth") && rep.Type == TypeWheel:
			if b, err := os.ReadFile(filepath.Join(rep.Dir, filepath.FromSlash(rel))); err == nil && bytes.Contains(b, []byte("import ")) {
				add("python-pth-code", "CWE-94", "The wheel installs a .pth file that runs code every time Python starts",
					"Lines starting with import in a .pth file run on every Python start, not only when the package is used.", rel, core.SevMedium)
			}
		case base == "setup.py" && rep.Type == TypeSdist:
			add("python-setup-script", "CWE-829", "Installing this source package runs setup.py",
				"pip runs setup.py on the installing machine to build this package. Prefer a wheel, or check setup.py first.", rel, core.SevLow)
		}
	}
	for _, rel := range rep.Setuid {
		sev := core.SevMedium
		if isImage {
			sev = core.SevLow
		}
		add("setuid-file", "CWE-250", "A file runs with its owner's rights (setuid or setgid)",
			"This file has the setuid or setgid bit. If it is owned by root and has a flaw, it lets a local user become root. Kestiro removed the bit when it unpacked the artifact.", rel, sev)
	}
	if isImage {
		for i, rel := range rep.Writable {
			if i == 20 {
				break
			}
			if strings.HasPrefix(rel, "rootfs/tmp/") || strings.HasPrefix(rel, "rootfs/var/tmp/") {
				continue
			}
			add("world-writable", "CWE-732", "Any user in the container can change this file",
				"The file is writable by every user, so a compromised process can replace it.", rel, core.SevLow)
		}
		return
	}
	// Prebuilt programs inside packages that should be source.
	for _, rel := range rels {
		p := filepath.Join(rep.Dir, filepath.FromSlash(rel))
		fi, err := os.Stat(p)
		if err != nil || fi.Size() < 64 || fi.Size() > 64<<20 {
			continue
		}
		head := sniff(p, 512)
		if triage.Detect(head) == triage.FormatUnknown {
			continue
		}
		rep.Programs = appendCap(rep.Programs, rel)
		desc := "A compiled program ships inside this package. It cannot be read like source code, so check where it comes from."
		if b, err := os.ReadFile(p); err == nil {
			if tr, err := triage.Bytes(b); err == nil {
				desc += fmt.Sprintf(" It is a %s %s program.", tr.Arch, strings.ToUpper(tr.Format))
				if w := tr.Weaknesses(); len(w) > 0 {
					desc += " " + w[0]
				}
			}
		}
		if len(rep.Programs) <= 20 {
			add("prebuilt-program", "CWE-506", "Prebuilt program inside the package", desc, rel, core.SevLow)
		}
	}
}

func sniff(p string, n int) []byte {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, n)
	k, _ := io.ReadFull(f, b)
	return b[:k]
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
