// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package update replaces the running kestiro binary with a newer release,
// but only after checking the release signature. CLI-006.
//
// A release directory holds:
//
//	checksums.txt       "<sha256>  <file>" per archive (as sha256sum writes it)
//	checksums.txt.sig   base64 Ed25519 signature over the exact bytes of checksums.txt
//	kestiro_<ver>_<os>_<arch>.tar.gz   (.zip on Windows)
//
// The signature is checked against a public key built into the binary
// (PublicKey, set with -ldflags at release time). The archive's SHA-256 must
// match its line in the signed checksums.txt. Only then is the binary
// extracted, smoke-tested and swapped in atomically.
package update

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// PublicKey is the base64 Ed25519 release-signing public key. Release builds
// set it with:
//
//	-ldflags "-X github.com/codefreex/kestiro/pkg/update.PublicKey=<base64>"
//
// A build without a key cannot update itself.
var PublicKey = ""

// Release file names.
const (
	ChecksumsFile = "checksums.txt"
	SignatureFile = "checksums.txt.sig"
	BinaryBase    = "kestiro"
)

// Targets are the platforms every release ships (CLI-001).
var Targets = []Target{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

// Target is one GOOS/GOARCH pair.
type Target struct{ OS, Arch string }

func (t Target) String() string { return t.OS + "/" + t.Arch }

// ArchiveName is the release archive for a version and platform, e.g.
// kestiro_1.2.3_linux_amd64.tar.gz. The version is written without a "v".
func ArchiveName(version, goos, goarch string) string {
	return fmt.Sprintf("%s_%s_%s_%s%s", BinaryBase, strings.TrimPrefix(version, "v"), goos, goarch, ArchiveExt(goos))
}

// ArchiveExt is ".zip" on Windows and ".tar.gz" elsewhere.
func ArchiveExt(goos string) string {
	if goos == "windows" {
		return ".zip"
	}
	return ".tar.gz"
}

// BinaryName is "kestiro.exe" on Windows and "kestiro" elsewhere.
func BinaryName(goos string) string {
	if goos == "windows" {
		return BinaryBase + ".exe"
	}
	return BinaryBase
}

var archiveRE = regexp.MustCompile(`^kestiro_(v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)_([a-z0-9]+)_([a-z0-9]+)(\.tar\.gz|\.zip)$`)

// ParseArchiveName splits a release archive name into version, OS and arch.
func ParseArchiveName(name string) (version, goos, goarch string, ok bool) {
	m := archiveRE.FindStringSubmatch(name)
	if m == nil || ArchiveExt(m[2]) != m[4] {
		return "", "", "", false
	}
	return strings.TrimPrefix(m[1], "v"), m[2], m[3], true
}

// ParseChecksums reads "<sha256>  <name>" lines. A line in "<sha256> *<name>"
// (binary mode) form is accepted too. Duplicate names are an error.
func ParseChecksums(b []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("checksums.txt line %d is malformed", n)
		}
		sum, name := strings.ToLower(f[0]), strings.TrimPrefix(f[1], "*")
		if len(sum) != 64 {
			return nil, fmt.Errorf("checksums.txt line %d has a bad SHA-256", n)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, fmt.Errorf("checksums.txt line %d has a bad SHA-256", n)
		}
		if name != path.Base(name) || name == "." || name == ".." {
			return nil, fmt.Errorf("checksums.txt line %d names a path, not a file", n)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("checksums.txt lists %s twice", name)
		}
		out[name] = sum
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read checksums.txt: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("checksums.txt is empty")
	}
	return out, nil
}

// FormatChecksums writes checksums in the same format ParseChecksums reads,
// sorted by file name.
func FormatChecksums(sums map[string]string) []byte {
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		fmt.Fprintf(&b, "%s  %s\n", sums[n], n)
	}
	return b.Bytes()
}

// ErrBadSignature means checksums.txt was not signed by a trusted key.
var ErrBadSignature = errors.New("the release signature does not match Kestiro's signing key")

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("release public key is not a base64 Ed25519 key")
	}
	return ed25519.PublicKey(raw), nil
}

// BuiltInKeys returns the keys compiled into this binary.
func BuiltInKeys() ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, s := range strings.FieldsFunc(PublicKey, func(r rune) bool { return r == ',' || r == ' ' }) {
		k, err := ParsePublicKey(s)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// SignChecksums returns the content of checksums.txt.sig.
func SignChecksums(priv ed25519.PrivateKey, checksums []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, checksums)) + "\n")
}

// VerifySignature checks checksums.txt.sig against any trusted key.
func VerifySignature(checksums, sigFile []byte, keys []ed25519.PublicKey) error {
	if len(keys) == 0 {
		return errors.New("no release signing key is built into this copy of Kestiro")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigFile)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	for _, k := range keys {
		if ed25519.Verify(k, checksums, sig) {
			return nil
		}
	}
	return ErrBadSignature
}

// SHA256Hex is the lowercase hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ExtractBinary pulls the kestiro binary for goos out of a release archive.
func ExtractBinary(archive []byte, goos string, maxSize int64) ([]byte, error) {
	want := BinaryName(goos)
	if goos == "windows" {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, fmt.Errorf("open release archive: %w", err)
		}
		for _, f := range zr.File {
			if path.Base(f.Name) != want || f.FileInfo().IsDir() {
				continue
			}
			if int64(f.UncompressedSize64) > maxSize {
				return nil, errors.New("the binary in the release archive is too large")
			}
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("read release archive: %w", err)
			}
			defer rc.Close()
			return readLimited(rc, maxSize)
		}
		return nil, fmt.Errorf("the release archive has no %s", want)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open release archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read release archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != want {
			continue
		}
		if h.Size > maxSize {
			return nil, errors.New("the binary in the release archive is too large")
		}
		return readLimited(tr, maxSize)
	}
	return nil, fmt.Errorf("the release archive has no %s", want)
}

func readLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("read release archive: %w", err)
	}
	if int64(len(b)) > max {
		return nil, errors.New("the binary in the release archive is too large")
	}
	return b, nil
}

// semver holds a parsed version.
type semver struct {
	major, minor, patch int
	pre                 []string
}

func parseSemver(v string) (semver, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var pre string
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v, pre = v[:i], v[i+1:]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	var n [3]int
	for i, p := range parts {
		x, err := strconv.Atoi(p)
		if err != nil || x < 0 {
			return semver{}, false
		}
		n[i] = x
	}
	s := semver{major: n[0], minor: n[1], patch: n[2]}
	if pre != "" {
		s.pre = strings.Split(pre, ".")
	}
	return s, true
}

// CompareVersions returns -1, 0 or 1 by semantic-version order. An
// unparseable version sorts before every valid one.
func CompareVersions(a, b string) int {
	x, okx := parseSemver(a)
	y, oky := parseSemver(b)
	switch {
	case !okx && !oky:
		return strings.Compare(a, b)
	case !okx:
		return -1
	case !oky:
		return 1
	}
	for _, d := range [][2]int{{x.major, y.major}, {x.minor, y.minor}, {x.patch, y.patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(x.pre) == 0 && len(y.pre) == 0:
		return 0
	case len(x.pre) == 0:
		return 1
	case len(y.pre) == 0:
		return -1
	}
	for i := 0; i < len(x.pre) && i < len(y.pre); i++ {
		if c := comparePre(x.pre[i], y.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(x.pre) < len(y.pre):
		return -1
	case len(x.pre) > len(y.pre):
		return 1
	}
	return 0
}

func comparePre(a, b string) int {
	ai, aerr := strconv.Atoi(a)
	bi, berr := strconv.Atoi(b)
	switch {
	case aerr == nil && berr == nil:
		switch {
		case ai < bi:
			return -1
		case ai > bi:
			return 1
		}
		return 0
	case aerr == nil:
		return -1
	case berr == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// EncodePublicKey is the base64 form used by PublicKey and the installers.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}
