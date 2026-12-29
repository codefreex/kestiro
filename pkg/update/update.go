// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// DefaultBaseURL serves the newest release's files.
const DefaultBaseURL = "https://github.com/codefreex/kestiro/releases/latest/download"

// VersionBaseURL serves one tagged release's files.
func VersionBaseURL(version string) string {
	return "https://github.com/codefreex/kestiro/releases/download/v" + strings.TrimPrefix(version, "v")
}

// EnvNoUpdate turns every update check off when set to 1, true or yes.
const EnvNoUpdate = "KESTIRO_NO_UPDATE"

// EnvBaseURL overrides where releases are downloaded from (mirrors, tests).
// The signature is still checked against the built-in key.
const EnvBaseURL = "KESTIRO_UPDATE_BASE_URL"

const (
	maxChecksumsSize = 1 << 20
	maxSigSize       = 4 << 10
	maxArchiveSize   = 300 << 20
	maxBinarySize    = 400 << 20
)

// Options configure a check or an update. Zero values use the defaults.
type Options struct {
	// BaseURL is the release folder. Default: $KESTIRO_UPDATE_BASE_URL, then
	// DefaultBaseURL (or VersionBaseURL when Version is set).
	BaseURL string
	// Version asks for a specific release instead of the newest one.
	Version string
	// CurrentVersion defaults to core.Version.
	CurrentVersion string
	GOOS, GOARCH   string
	// Keys are the trusted signing keys. Default: BuiltInKeys().
	Keys   []ed25519.PublicKey
	Client *http.Client
	// Offline (the --offline flag) forbids any network use.
	Offline bool
	// NoUpdate (the --no-update flag) turns updates off for this run.
	NoUpdate bool
	// ExePath is the binary to replace. Default: os.Executable().
	ExePath string
	// AllowDowngrade permits installing an older release.
	AllowDowngrade bool
	// SmokeTest runs the new binary before it is swapped in. Default runs
	// "<new> version --json" and checks the version. Tests may replace it.
	SmokeTest func(ctx context.Context, path, wantVersion string) error
	Getenv    func(string) string
}

func (o *Options) getenv(k string) string {
	if o.Getenv != nil {
		return o.Getenv(k)
	}
	return os.Getenv(k)
}

func (o *Options) current() string {
	if o.CurrentVersion != "" {
		return o.CurrentVersion
	}
	return core.Version
}

func (o *Options) goos() string {
	if o.GOOS != "" {
		return o.GOOS
	}
	return runtime.GOOS
}

func (o *Options) goarch() string {
	if o.GOARCH != "" {
		return o.GOARCH
	}
	return runtime.GOARCH
}

func (o *Options) baseURL() string {
	if o.BaseURL != "" {
		return strings.TrimRight(o.BaseURL, "/")
	}
	if v := strings.TrimSpace(o.getenv(EnvBaseURL)); v != "" {
		return strings.TrimRight(v, "/")
	}
	if o.Version != "" {
		return VersionBaseURL(o.Version)
	}
	return DefaultBaseURL
}

func (o *Options) keys() ([]ed25519.PublicKey, error) {
	if len(o.Keys) > 0 {
		return o.Keys, nil
	}
	return BuiltInKeys()
}

// Disabled reports whether update checks are off and why. When it returns
// true, no network request is made.
func Disabled(o Options) (bool, string) {
	switch strings.ToLower(strings.TrimSpace(o.getenv(EnvNoUpdate))) {
	case "1", "true", "yes", "on":
		return true, "updates are turned off because " + EnvNoUpdate + " is set"
	}
	if o.NoUpdate {
		return true, "updates are turned off by --no-update"
	}
	if o.Offline {
		return true, "updates are turned off in offline mode"
	}
	return false, ""
}

// Release describes a verified release for this platform.
type Release struct {
	Version   string `json:"version"`
	Archive   string `json:"archive"`
	SHA256    string `json:"sha256"`
	BaseURL   string `json:"base_url"`
	Current   string `json:"current_version"`
	Newer     bool   `json:"newer"`
	checksums []byte
}

// Check downloads and verifies checksums.txt and its signature and finds the
// archive for this platform. It never downloads the archive itself.
func Check(ctx context.Context, o Options) (*Release, error) {
	if off, why := Disabled(o); off {
		return nil, core.Refused("%s", capitalize(why))
	}
	if o.Version != "" && !versionRE.MatchString(o.Version) {
		return nil, core.Usage("--version %q is not a release version such as 0.4.1", o.Version)
	}
	keys, err := o.keys()
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, core.Refused("this copy of Kestiro was built from source, so it does not update itself. Update it with git pull and build it again, or install a release with the install script")
	}
	base := o.baseURL()
	if err := checkURL(base); err != nil {
		return nil, core.Usage("%v", err)
	}
	sums, err := fetch(ctx, o.Client, base+"/"+ChecksumsFile, maxChecksumsSize, o.current())
	if errors.Is(err, errNotFound) {
		return nil, noRelease(base, o.Version)
	}
	if err != nil {
		return nil, err
	}
	sig, err := fetch(ctx, o.Client, base+"/"+SignatureFile, maxSigSize, o.current())
	if err != nil {
		return nil, err
	}
	if err := VerifySignature(sums, sig, keys); err != nil {
		return nil, core.Refused("update refused: %v. Nothing was changed", err)
	}
	table, err := ParseChecksums(sums)
	if err != nil {
		return nil, core.Refused("update refused: %v", err)
	}
	rel := &Release{BaseURL: base, Current: o.current(), checksums: sums}
	// A mirror may list several releases. Without --version, someone on a
	// stable release is only offered a pre-release (1.3.0-rc.1) when the
	// list holds no stable build at all.
	stableOnly := o.Version == "" && !isPrerelease(o.current())
	var pre Release
	for name, sum := range table {
		v, goos, goarch, ok := ParseArchiveName(name)
		if !ok || goos != o.goos() || goarch != o.goarch() {
			continue
		}
		if o.Version != "" && CompareVersions(v, o.Version) != 0 {
			continue
		}
		best := rel
		if stableOnly && isPrerelease(v) {
			best = &pre
		}
		if best.Archive != "" && CompareVersions(v, best.Version) <= 0 {
			continue
		}
		best.Version, best.Archive, best.SHA256 = v, name, sum
	}
	if rel.Archive == "" {
		rel.Version, rel.Archive, rel.SHA256 = pre.Version, pre.Archive, pre.SHA256
	}
	if rel.Archive == "" {
		return nil, fmt.Errorf("the release has no build for %s/%s", o.goos(), o.goarch())
	}
	rel.Newer = CompareVersions(rel.Version, rel.Current) > 0
	return rel, nil
}

// noRelease says what it means that a release folder has no checksum list.
func noRelease(base, version string) error {
	const page = "https://github.com/codefreex/kestiro/releases"
	switch {
	case base == DefaultBaseURL:
		return errors.New("no release of Kestiro has been published yet, so there is nothing to update to. Releases are listed at " + page)
	case version != "" && base == VersionBaseURL(version):
		return fmt.Errorf("there is no Kestiro release %s. Releases are listed at %s", strings.TrimPrefix(version, "v"), page)
	}
	return fmt.Errorf("there is no Kestiro release at %s (it has no %s)", base, ChecksumsFile)
}

// versionRE is a release version as written in archive names, with an
// optional "v". It is checked before the version goes into a download URL.
var versionRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$`)

// isPrerelease reports whether v is a valid version with a pre-release part.
func isPrerelease(v string) bool {
	s, ok := parseSemver(v)
	return ok && len(s.pre) > 0
}

// Result reports what Update did.
type Result struct {
	Release *Release `json:"release"`
	Updated bool     `json:"updated"`
	Path    string   `json:"path,omitempty"`
}

// Update checks for a release and, if it is newer (or AllowDowngrade is set
// and it differs), downloads, verifies and installs it.
func Update(ctx context.Context, o Options) (*Result, error) {
	exe, err := o.exePath()
	if err != nil {
		return nil, err
	}
	CleanupOld(exe)
	if msg := managedInstall(exe); msg != "" {
		return nil, core.Refused("%s", msg)
	}
	rel, err := Check(ctx, o)
	if err != nil {
		return nil, err
	}
	res := &Result{Release: rel, Path: exe}
	cmp := CompareVersions(rel.Version, rel.Current)
	switch {
	case cmp == 0:
		return res, nil
	case cmp < 0 && !o.AllowDowngrade:
		return nil, core.Refused("release %s is older than the installed %s; pass --allow-downgrade to install it anyway", rel.Version, rel.Current)
	}
	archive, err := fetch(ctx, o.Client, rel.BaseURL+"/"+rel.Archive, maxArchiveSize, o.current())
	if err != nil {
		return nil, err
	}
	if got := SHA256Hex(archive); got != rel.SHA256 {
		return nil, core.Refused("update refused: the downloaded archive does not match the signed checksum. Nothing was changed")
	}
	bin, err := ExtractBinary(archive, o.goos(), maxBinarySize)
	if err != nil {
		return nil, err
	}
	smoke := o.SmokeTest
	if smoke == nil {
		smoke = defaultSmokeTest
	}
	if err := ReplaceExecutable(ctx, exe, bin, func(p string) error { return smoke(ctx, p, rel.Version) }); err != nil {
		return nil, err
	}
	res.Updated = true
	return res, nil
}

func (o *Options) exePath() (string, error) {
	p := o.ExePath
	if p == "" {
		var err error
		p, err = os.Executable()
		if err != nil {
			return "", fmt.Errorf("find the running kestiro binary: %w", err)
		}
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Abs(p)
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("release address %q is not a valid URL", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("release address must use https")
}

// errNotFound means that the server answered, and has no such file.
var errNotFound = errors.New("not found on the release server")

// fetch GETs url with a size limit. The request carries only a User-Agent
// with the version: no install id, no telemetry (CLI-004).
func fetch(ctx context.Context, c *http.Client, rawURL string, limit int64, version string) ([]byte, error) {
	c = releaseClient(c)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", "kestiro/"+version)
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", fileName(rawURL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("download %s: %w", fileName(rawURL), errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: server answered HTTP %d", fileName(rawURL), resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("download %s: file is larger than expected", fileName(rawURL))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", fileName(rawURL), err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("download %s: file is larger than expected", fileName(rawURL))
	}
	return b, nil
}

// releaseClient returns a copy of c (or a default client) whose redirects
// must stay on addresses checkURL accepts: a release server may send the
// download to a CDN, but never to plain http on another machine.
func releaseClient(c *http.Client) *http.Client {
	var cc http.Client
	if c != nil {
		cc = *c
	} else {
		cc.Timeout = 5 * time.Minute
	}
	prev := cc.CheckRedirect
	cc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("the release server redirected too many times")
		}
		if err := checkURL(req.URL.String()); err != nil {
			return fmt.Errorf("the release server redirected to an address that does not use https")
		}
		if prev != nil {
			return prev(req, via)
		}
		return nil
	}
	return &cc
}

func fileName(raw string) string {
	if i := strings.LastIndexByte(raw, '/'); i >= 0 {
		return raw[i+1:]
	}
	return raw
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func defaultSmokeTest(ctx context.Context, p, want string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "version", "--json")
	cmd.Env = append(os.Environ(), EnvNoUpdate+"=1")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("the new binary did not start: %w", err)
	}
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return errors.New("the new binary did not report its version")
	}
	if CompareVersions(v.Version, want) != 0 {
		return fmt.Errorf("the new binary reports version %s, expected %s", v.Version, want)
	}
	return nil
}

// oldSuffix marks the previous binary kept during a Windows swap.
const oldSuffix = ".old"

// CleanupOld removes a binary left from a previous update (Windows cannot
// delete a running executable, so it is renamed and removed next time).
func CleanupOld(exe string) {
	_ = os.Remove(exe + oldSuffix)
}

// ReplaceExecutable writes newBin next to exe, runs check on it, then swaps
// it in. On Unix the swap is one atomic rename. On Windows the running file
// is first renamed to exe.old (a running .exe can be renamed but not
// overwritten); if the second rename fails the old binary is put back.
func ReplaceExecutable(ctx context.Context, exe string, newBin []byte, check func(path string) error) error {
	dir := filepath.Dir(exe)
	mode := os.FileMode(0o755)
	if st, err := os.Stat(exe); err == nil {
		mode = st.Mode().Perm() | 0o100
	}
	tmp, err := os.CreateTemp(dir, ".kestiro-update-*"+filepath.Ext(exe))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return core.Refused("Kestiro is installed in %s, which this account cannot write to. Run the update with the rights you used to install it, or reinstall with the install script", dir)
		}
		return fmt.Errorf("prepare update in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(newBin); err != nil {
		tmp.Close()
		return fmt.Errorf("write new binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write new binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write new binary: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("set permissions on new binary: %w", err)
	}
	if check != nil {
		if err := check(tmpPath); err != nil {
			return fmt.Errorf("update stopped before replacing anything: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		old := exe + oldSuffix
		_ = os.Remove(old)
		if err := os.Rename(exe, old); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("move the current binary aside: %w", err)
		}
		if err := os.Rename(tmpPath, exe); err != nil {
			if rerr := os.Rename(old, exe); rerr != nil {
				return fmt.Errorf("install new binary failed (%v) and restoring the old one failed (%v); the previous binary is at %s", err, rerr, old)
			}
			return fmt.Errorf("install new binary: %w", err)
		}
		keep = true
		return nil
	}
	if err := os.Rename(tmpPath, exe); err != nil {
		return fmt.Errorf("install new binary: %w", err)
	}
	keep = true
	return nil
}
