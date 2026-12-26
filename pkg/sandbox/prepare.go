// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox/tunnel"
)

// Two clean steps (ENT-010, 09 T2).
//
// Most real projects cannot run their tests without packages, and packages
// come from the internet. A run that has both the network and a proof in it
// proves little: the network must be off while a flaw is reproduced. So the
// work is split:
//
//	Step A, "fetch packages": Prepare installs what the project declares. The
//	container has no network. Its only way out is DownloadProxy, limited to
//	that project's package registries. The result is kept as a local image,
//	named after everything that decides its content.
//
//	Step B, "run the proof or the tests": Run with Spec.Prepared starts from
//	that image with the current code copied over it and no way out at all.

// Preparer is a Runner that can install packages in a step of its own.
type Preparer interface {
	Runner
	Prepare(ctx context.Context, ps PrepareSpec) (*Prepared, error)
}

// PrepareSpec describes the package step.
type PrepareSpec struct {
	Purpose Purpose
	// Image is the base image with the language tools.
	Image string
	// WorkDir is the project folder on this computer. It is copied, never
	// changed.
	WorkDir string
	// Key names the content that decides the result: a hash over the lock
	// files and manifests, plus something that identifies the project, so two
	// projects never share installed packages.
	Key string
	// Hosts are the package registries that may be contacted.
	Hosts []DownloadHost
	// Fetch is the shell script that downloads and installs packages.
	Fetch string
	// Build is an optional shell script that runs afterwards with the network
	// off, on the same files (compile, install scripts). When it fails the
	// packages are still kept and PackagesInfo.Warning says so.
	Build string
	// Dir is the folder inside the project the scripts run in.
	Dir string
	// Env is set in both scripts and in every later run.
	Env map[string]string
	// FetchEnv is set only while packages are fetched.
	FetchEnv map[string]string
	// Path is put in front of PATH in the scripts and in later runs.
	Path []string
	// SystemPackages are operating-system packages to install first, by name.
	SystemPackages []string
	// StoredOnly uses an earlier result and never downloads anything. When
	// there is none, Prepare returns ErrNotStored.
	StoredOnly bool
	// Fresh never reads or keeps an earlier result (hosted jobs, where
	// nothing may pass from one job to the next). Call Discard afterwards.
	Fresh bool
	// Ref names the job these containers belong to (see Spec.Ref).
	Ref string

	CPUs        float64
	MemoryBytes int64
	Pids        int
	// Timeout covers the whole step (default 20 minutes).
	Timeout time.Duration
	Log     func(string)
	// Download tunes the proxy.
	Download DownloadOptions
}

// PackagesInfo is what a proof records about the package step.
type PackagesInfo struct {
	Key            string    `json:"key"`
	Base           string    `json:"base_image"`
	InstalledAt    time.Time `json:"installed_at"`
	Reused         bool      `json:"reused"`
	Hosts          []string  `json:"registries,omitempty"`
	Blocked        []string  `json:"blocked,omitempty"`
	Bytes          int64     `json:"downloaded_bytes,omitempty"`
	Seconds        float64   `json:"seconds,omitempty"`
	SystemPackages []string  `json:"system_packages,omitempty"`
	Warning        string    `json:"warning,omitempty"`
	// Isolation says how the installation itself was kept apart. It can be
	// weaker than for the run: a virtual machine gets its packages from a
	// container.
	Isolation string `json:"isolation,omitempty"`
}

// ErrNotStored says that StoredOnly found no installed packages.
var ErrNotStored = errors.New("the project's packages are not installed yet")

// Prepared is an installed set of packages, ready for runs with no network.
type Prepared struct {
	Info PackagesInfo

	owner *Docker
	image string // image id
	tag   string
	env   map[string]string
	path  []string
	fresh bool
}

// Stages of the package step, as PrepareError names them.
const (
	StagePackages       = "packages"
	StageSystemPackages = "system packages"
)

// PrepareError says why packages could not be installed.
type PrepareError struct {
	Stage    string
	ExitCode int
	Output   string
	Blocked  []string
	TimedOut bool
	Limit    string // "memory", "time", "disk" or "download size" when a limit ended it
}

func (e *PrepareError) Error() string {
	msg := "the project's packages could not be installed"
	if e.Stage == StageSystemPackages {
		msg = "the system packages could not be installed"
	}
	switch {
	case e.TimedOut:
		msg += ": the step ran out of time"
	case e.Limit != "":
		msg += ": the step went over its " + e.Limit + " limit"
	case e.ExitCode != 0:
		msg += fmt.Sprintf(" (exit code %d)", e.ExitCode)
	}
	if hosts := e.BlockedHosts(); len(hosts) > 0 {
		msg += "; it asked for " + strings.Join(hosts, ", ") + ", which is not one of this project's package registries"
	}
	return msg
}

// BlockedHosts are the hosts the step asked for that are not on the list.
func (e *PrepareError) BlockedHosts() []string {
	seen := map[string]bool{}
	var out []string
	for _, b := range e.Blocked {
		h := strings.TrimPrefix(b, "block ")
		if strings.Contains(h, " (") {
			continue // on the list, refused for another reason
		}
		h = strings.TrimSuffix(strings.TrimSuffix(h, ":443"), ":80")
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

const (
	depsLabel    = "io.kestiro.packages"
	depsKeep     = 12 // newest package sets kept on this computer
	guestHome    = "/kestiro"
	depsFormat   = "4" // raise when the layout inside the image changes
	prepareFiles = 65536
)

var systemPackageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,99}$`)

// ValidSystemPackage reports whether name is a plain package name.
func ValidSystemPackage(name string) bool { return systemPackageRe.MatchString(name) }

// systemHosts serve operating-system packages for Debian, Ubuntu and Alpine
// images. The package managers check signatures themselves.
var systemHosts = []DownloadHost{{Host: "deb.debian.org"}, {Host: "security.debian.org"}, {Host: "archive.ubuntu.com"},
	{Host: "security.ubuntu.com"}, {Host: "ports.ubuntu.com"}, {Host: "dl-cdn.alpinelinux.org"}}

const systemScript = `set -e
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  o="-o Acquire::http::Proxy=$HTTP_PROXY -o Acquire::https::Proxy=$HTTP_PROXY -o Acquire::https::CaInfo=$SSL_CERT_FILE -o APT::Sandbox::User=root -o Dpkg::Use-Pty=0"
  apt-get $o update -q
  apt-get $o install -y -q --no-install-recommends "$@"
  rm -rf /var/lib/apt/lists/*
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache "$@"
else
  echo "this image has no package manager Kestiro knows (apt or apk)" >&2
  exit 3
fi`

func (ps PrepareSpec) log(format string, a ...any) {
	if ps.Log != nil {
		ps.Log(redact.String(fmt.Sprintf(format, a...)))
	}
}

func (ps *PrepareSpec) normalize() error {
	if ps.WorkDir == "" || ps.Image == "" || strings.TrimSpace(ps.Key) == "" {
		return core.Usage("sandbox: installing packages needs a project folder, an image and a key")
	}
	spec, err := Normalize(Spec{Purpose: ps.Purpose, Image: ps.Image, Cmd: []string{"sh"}, CPUs: ps.CPUs, MemoryBytes: ps.MemoryBytes,
		Pids: ps.Pids, Timeout: ps.Timeout, Env: ps.Env})
	if err != nil {
		return err
	}
	ps.CPUs, ps.MemoryBytes, ps.Pids = spec.CPUs, spec.MemoryBytes, spec.Pids
	if ps.Timeout == 0 {
		ps.Timeout = 20 * time.Minute
	}
	ps.Dir = strings.TrimPrefix(path.Clean("/"+filepath.ToSlash(ps.Dir)), "/")
	for _, s := range ps.SystemPackages {
		if !ValidSystemPackage(s) {
			return core.Usage("%q is not a system package name", s)
		}
	}
	ps.SystemPackages = append([]string(nil), ps.SystemPackages...)
	sort.Strings(ps.SystemPackages)
	return nil
}

func (ps PrepareSpec) key(baseID string) string {
	hosts := make([]string, 0, len(ps.Hosts))
	for _, h := range ps.Hosts {
		hosts = append(hosts, h.Host+strings.Join(h.Paths, ","))
	}
	b, _ := json.Marshal([]any{depsFormat, ps.Key, baseID, ps.Fetch, ps.Build, ps.Dir, ps.Env, ps.FetchEnv, ps.Path, ps.SystemPackages, hosts})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:40]
}

// AsPreparer returns r as a Preparer when it can install packages here and
// now, or says why it cannot. A runner may know how to and still lack
// something on this computer: a virtual machine needs a container engine for
// this step.
func AsPreparer(ctx context.Context, r Runner) (Preparer, error) {
	p, ok := r.(Preparer)
	if !ok {
		return nil, unavailable("%s cannot install packages in a step of its own", r.Name())
	}
	if c, ok := r.(interface{ CanPrepare(context.Context) error }); ok {
		if err := c.CanPrepare(ctx); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Prepare implements Preparer.
func (d *Docker) Prepare(ctx context.Context, ps PrepareSpec) (*Prepared, error) {
	if err := ps.normalize(); err != nil {
		return nil, err
	}
	if err := d.Available(ctx); err != nil {
		return nil, err
	}
	image := d.imageRef(ps.Image)
	if err := d.ensureImage(ctx, image); err != nil {
		return nil, err
	}
	base, err := d.inspectImage(ctx, image)
	if err != nil {
		return nil, err
	}
	named := ps.Image
	if base.Digest != "" && !strings.Contains(named, "@") {
		named += "@" + base.Digest
	}
	d.sweepNowAndThen(ctx)
	key := ps.key(base.ID)
	out := &Prepared{owner: d, tag: d.packagesRepo() + ":" + key, env: ps.Env, path: ps.Path, fresh: ps.Fresh,
		Info: PackagesInfo{Key: key, Base: named, SystemPackages: ps.SystemPackages}}
	if ps.Fresh {
		out.tag = d.packagesRepo() + ":job-" + strings.ToLower(strings.TrimPrefix(core.NewID("sbx"), "sbx_"))
	} else if info, id, ok := d.storedPackages(ctx, out.tag); ok {
		info.Reused = true
		out.Info, out.image = info, id
		return out, nil
	} else if ps.StoredOnly && len(ps.Hosts)+len(ps.SystemPackages) > 0 {
		return nil, ErrNotStored
	}
	bin, err := d.netHelper(base.Arch)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, ps.Timeout)
	defer cancel()
	from := base.ID
	if len(ps.SystemPackages) > 0 {
		ps.log("Installing system packages: %s", strings.Join(ps.SystemPackages, ", "))
		if from, err = d.installSystem(ctx, ps, base.ID, bin); err != nil {
			return nil, err
		}
	}
	if len(ps.Hosts) > 0 {
		ps.log("Fetching the project's packages (only %s can be reached)", hostList(ps.Hosts))
	} else {
		ps.log("Getting the project ready (the network is off)")
	}
	if err := d.installProject(ctx, ps, from, bin, out, start); err != nil {
		return nil, err
	}
	if !ps.Fresh {
		d.prune(context.WithoutCancel(ctx), out.tag)
	}
	return out, nil
}

func hostList(hosts []DownloadHost) string {
	var h []string
	for _, x := range hosts {
		h = append(h, x.Host)
	}
	return strings.Join(h, ", ")
}

// Discard removes a fresh result. It does nothing for a kept one.
func (p *Prepared) Discard(ctx context.Context) {
	if p == nil || !p.fresh || p.owner == nil {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	_, _, _, _ = p.owner.docker(cctx, nil, "image", "rm", "-f", p.tag)
	p.owner.disks.remove(p.image)
}

// storedPackages finds an earlier result. The label is written by Kestiro
// after the container has stopped, so code in it cannot forge one.
func (d *Docker) storedPackages(ctx context.Context, tag string) (PackagesInfo, string, bool) {
	ictx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, _, code, err := d.docker(ictx, nil, "image", "inspect", "--format", `{{.Id}}|{{index .Config.Labels "`+depsLabel+`"}}`, tag)
	if err != nil || code != 0 {
		return PackagesInfo{}, "", false
	}
	id, label, ok := strings.Cut(strings.TrimSpace(string(out)), "|")
	raw, derr := hex.DecodeString(label)
	var info PackagesInfo
	if !ok || derr != nil || json.Unmarshal(raw, &info) != nil || info.Key == "" {
		return PackagesInfo{}, "", false
	}
	return info, imageID(id), true
}

func imageID(id string) string {
	id = strings.TrimSpace(id)
	if id != "" && !strings.HasPrefix(id, "sha256:") {
		id = "sha256:" + id // Podman prints the bare hash
	}
	return id
}

// box is one container used for the package step. Its only program is the
// network helper, which runs the scripts Kestiro sends.
type box struct {
	d       *Docker
	name    string
	host    *tunnel.Host
	stop    func()
	out     *cappedBuffer
	dockerr *cappedBuffer
	full    atomic.Bool // it wrote more than it may and was ended
}

func untilLabel(limit time.Duration) string {
	return fmt.Sprintf("io.kestiro.until=%d", time.Now().Add(limit+10*time.Minute).Unix())
}

// gvisorWritesThrough makes gVisor write to the container's own file system.
// By default it keeps every change in a place that ends with the container, so
// the saved image would lack the packages and still have the project's files.
const gvisorWritesThrough = "dev.gvisor.flag.overlay2=none"

func (d *Docker) openBox(ctx context.Context, spec Spec, user, image string, extra []string, fill func(io.Writer) error) (*box, error) {
	b := &box{d: d, name: d.containerName(core.NewID("sbx")), out: newCappedBuffer(4 << 20), dockerr: newCappedBuffer(64 << 10)}
	plan := dockerPlan{name: b.name, user: user, runtime: d.runtime, podman: d.usesPodman()}
	args := append([]string{"create", "--interactive"}, plan.hardened(spec, prepareFiles)...)
	args = append(args, "--label", untilLabel(spec.Timeout))
	if d.runtime == "runsc" {
		args = append(args, "--annotation", gvisorWritesThrough)
	}
	args = append(args, extra...)
	args = append(args, "--entrypoint", guestHome+"/bin/kestiro-net", image, "--container", "--port", fmt.Sprint(guestProxyPort))
	if err := d.create(ctx, args); err != nil {
		d.remove(b.name)
		return nil, err
	}
	if err := d.copyIn(ctx, b.name, fill); err != nil {
		d.remove(b.name)
		return nil, err
	}
	if user == nobodyUser {
		if err := d.giveHome(ctx, b.name); err != nil {
			d.remove(b.name)
			return nil, err
		}
	}
	cmd := d.command(context.Background(), "start", "--attach", "--interactive", b.name)
	in, err := cmd.StdinPipe()
	if err != nil {
		d.remove(b.name)
		return nil, fmt.Errorf("start container: %w", err)
	}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, b.dockerr
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		d.remove(b.name)
		return nil, fmt.Errorf("start container: %w", err)
	}
	b.host = tunnel.NewHost(pr, in, b.out, b.out)
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		pw.Close()
		<-b.host.Done()
		done <- err
	}()
	wctx, stopWatch := context.WithCancel(context.Background())
	go func() {
		select {
		case <-watchDisk(wctx, d.writtenIn(b.name)):
			b.full.Store(true)
			d.kill(b.name)
		case <-wctx.Done():
		}
	}()
	stopped := false
	b.stop = func() {
		if stopped {
			return
		}
		stopped = true
		stopWatch()
		in.Close() // the helper ends when its input does
		select {
		case <-done:
			return
		case <-time.After(3 * time.Second):
		}
		_ = d.stop(b.name, cmd, done)
	}
	return b, nil
}

// createGrace is how long a stop waits for a container that is being made. It
// has not started, so nothing in it runs meanwhile.
const createGrace = 500 * time.Millisecond

// create makes a container without starting it. The engine goes on making one
// when its client is ended, and a container that is there only after the
// clean-up would stay. So a stop lets the engine finish first.
func (d *Docker) create(ctx context.Context, args []string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cctx, end := context.WithCancel(context.WithoutCancel(ctx))
	defer end()
	defer context.AfterFunc(ctx, func() {
		select {
		case <-time.After(createGrace):
			end()
		case <-cctx.Done():
		}
	})()
	_, errOut, code, err := d.docker(cctx, nil, args...)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && code == 0 {
		return nil
	}
	return fmt.Errorf("the container could not be created: %s", redact.String(strings.TrimSpace(firstLine(errOut))))
}

// close stops and removes the container.
func (b *box) close() {
	b.stop()
	b.d.remove(b.name)
}

func (b *box) oom() bool {
	ictx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, _, code, err := b.d.docker(ictx, nil, "inspect", "--format", "{{.State.OOMKilled}}", b.name)
	return err == nil && code == 0 && strings.TrimSpace(string(out)) == "true"
}

// copyIn streams a tar archive into the container's file system.
func (d *Docker) copyIn(ctx context.Context, name string, fill func(io.Writer) error) error {
	pr, pw := io.Pipe()
	cmd := d.command(ctx, "cp", "-", name+":/")
	var errb bytes.Buffer
	cmd.Stdin, cmd.Stderr = pr, &errb
	cmd.WaitDelay = 5 * time.Second
	filled := make(chan error, 1)
	go func() {
		err := fill(pw)
		pw.CloseWithError(err)
		filled <- err
	}()
	err := cmd.Run()
	pr.CloseWithError(errors.New("the container stopped reading"))
	ferr := <-filled
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if msg := strings.TrimSpace(firstLine(errb.Bytes())); msg != "" && ferr == nil {
			return fmt.Errorf("copy the project into the container: %s", redact.String(msg))
		}
		if ferr != nil {
			return ferr
		}
		return fmt.Errorf("copy the project into the container: %w", err)
	}
	return ferr
}

// giveHome points the container user's entry in /etc/passwd at a folder that
// exists. Some tools ignore HOME: .NET does not even start for a user whose
// listed home is missing. An image without a normal user list is left alone.
func (d *Docker) giveHome(ctx context.Context, name string) error {
	out, _, code, err := d.docker(ctx, nil, "cp", name+":/etc/passwd", "-")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || code != 0 {
		return nil
	}
	tr := tar.NewReader(bytes.NewReader(out))
	h, err := tr.Next()
	if err != nil || h.Typeflag != tar.TypeReg || h.Size > 1<<20 {
		return nil
	}
	old, err := io.ReadAll(tr)
	if err != nil {
		return nil
	}
	return d.copyIn(ctx, name, func(w io.Writer) error {
		tw := tar.NewWriter(w)
		if err := tarFile(tw, "etc/passwd", userList(old), 0, 0o644); err != nil {
			return err
		}
		return tw.Close()
	})
}

// userList is an /etc/passwd in which user 65534 lives in Kestiro's folder.
func userList(old []byte) []byte {
	mine := fmt.Sprintf("nobody:x:%d:%d:nobody:%s/home:/bin/sh\n", guestNobody, guestNobody, guestHome)
	var b bytes.Buffer
	done := false
	for _, line := range strings.Split(string(old), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if f := strings.Split(line, ":"); len(f) > 2 && (f[0] == "nobody" || f[2] == fmt.Sprint(guestNobody)) {
			if !done {
				b.WriteString(mine)
			}
			done = true
			continue
		}
		b.WriteString(line + "\n")
	}
	if !done {
		b.WriteString(mine)
	}
	return b.Bytes()
}

// keptChanges checks that what the install did is in the stopped container. The
// last thing every install does is to remove the download certificate that was
// copied in, so when the certificate is still there, nothing was written.
func (d *Docker) keptChanges(ctx context.Context, name string) error {
	if d.runtime != "runsc" {
		return nil
	}
	_, errOut, code, err := d.docker(ctx, nil, "cp", name+":"+guestHome+"/net/ca.pem", "-")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && code == 0 {
		return errors.New("gVisor did not save the installed packages; update gVisor (runsc) and Docker, then try again")
	}
	if err != nil || !strings.Contains(strings.ToLower(string(errOut)), "could not find the file") {
		return fmt.Errorf("check the installed packages: %s", redact.String(strings.TrimSpace(firstLine(errOut))))
	}
	return nil
}

// commit saves the stopped container as an image.
func (d *Docker) commit(ctx context.Context, name, tag string, info PackagesInfo) (string, error) {
	if err := d.keptChanges(ctx, name); err != nil {
		return "", err
	}
	raw, err := json.Marshal(info)
	if err != nil {
		return "", err
	}
	out, errOut, code, err := d.docker(ctx, nil, "commit", "--change", "LABEL "+depsLabel+"="+hex.EncodeToString(raw), name, tag)
	if err != nil || code != 0 {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("keep the installed packages: %s", redact.String(strings.TrimSpace(firstLine(errOut))))
	}
	return imageID(string(out)), nil
}

// netFiles are the files the download step needs besides the project.
func netFiles(tw *tar.Writer, bin []byte, px *DownloadProxy, uid int) error {
	for _, dir := range []string{"kestiro", "kestiro/bin"} {
		if err := tarDir(tw, dir, 0); err != nil {
			return err
		}
	}
	if err := tarFile(tw, "kestiro/bin/kestiro-net", bin, 0, 0o755); err != nil {
		return err
	}
	for _, dir := range []string{"kestiro/home", "kestiro/tmp", "kestiro/cache", "kestiro/net"} {
		if err := tarDir(tw, dir, uid); err != nil {
			return err
		}
	}
	if err := tarFile(tw, "kestiro/net/ca.pem", px.CertPEM(), uid, 0o644); err != nil {
		return err
	}
	return tarFile(tw, "kestiro/net/ca.jks", px.JavaTrustStore(), uid, 0o644)
}

// netEnv points the usual tools at the proxy and its certificate.
func netEnv() []string {
	ca := guestHome + "/net/ca.pem"
	env := proxyEnv(guestProxyURL, true)
	for _, k := range []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "PIP_CERT", "CURL_CA_BUNDLE",
		"GIT_SSL_CAINFO", "CARGO_HTTP_CAINFO", "COMPOSER_CAFILE", "BUNDLE_SSL_CA_CERT", "DENO_CERT"} {
		env = append(env, k+"="+ca)
	}
	java := []string{"-Dhttp.proxyHost=127.0.0.1", fmt.Sprintf("-Dhttp.proxyPort=%d", guestProxyPort),
		"-Dhttps.proxyHost=127.0.0.1", fmt.Sprintf("-Dhttps.proxyPort=%d", guestProxyPort),
		"-Djavax.net.ssl.trustStore=" + guestHome + "/net/ca.jks", "-Djavax.net.ssl.trustStoreType=JKS",
		"-Djavax.net.ssl.trustStorePassword=" + javaStorePassword}
	return append(env, "JAVA_TOOL_OPTIONS="+strings.Join(append(java, javaDirs...), " "))
}

// javaDirs keep Java out of /tmp, where programs cannot be started.
var javaDirs = []string{"-Djava.io.tmpdir=" + guestHome + "/tmp", "-Duser.home=" + guestHome + "/home"}

// baseEnv is set in every script and run that uses installed packages.
func baseEnv(extra map[string]string) []string {
	env := []string{"HOME=" + guestHome + "/home", "TMPDIR=" + guestHome + "/tmp", "XDG_CACHE_HOME=" + guestHome + "/cache", "CI=true",
		"JAVA_TOOL_OPTIONS=" + strings.Join(javaDirs, " ")}
	for _, k := range sortedKeys(extra) {
		env = append(env, k+"="+extra[k])
	}
	return env
}

// withPath runs cmd with folders put in front of PATH.
func withPath(dirs, cmd []string) []string {
	if len(dirs) == 0 {
		return cmd
	}
	return append([]string{"/bin/sh", "-c", `PATH="$0:$PATH"; export PATH; exec "$@"`, strings.Join(dirs, ":")}, cmd...)
}

func (d *Docker) installSystem(ctx context.Context, ps PrepareSpec, baseID string, bin []byte) (string, error) {
	sum := sha256.Sum256([]byte(depsFormat + baseID + systemScript + strings.Join(ps.SystemPackages, " ")))
	tag := d.packagesRepo() + ":system-" + hex.EncodeToString(sum[:])[:32]
	if _, id, ok := d.storedPackages(ctx, tag); ok {
		return id, nil // holds signed distribution packages only, no project content
	}
	px, err := NewDownloadProxy(systemHosts, ps.Download)
	if err != nil {
		return "", err
	}
	defer px.Close()
	spec := Spec{CPUs: ps.CPUs, MemoryBytes: ps.MemoryBytes, Pids: ps.Pids, Timeout: ps.Timeout, Ref: ps.Ref}
	// The package manager needs the container's own root user and the rights
	// to set owners inside it. No project file is present in this container.
	var caps []string
	for _, c := range []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "SETGID", "SETUID"} {
		caps = append(caps, "--cap-add", c)
	}
	b, err := d.openBox(ctx, spec, "0:0", baseID, caps, func(w io.Writer) error {
		tw := tar.NewWriter(w)
		if err := netFiles(tw, bin, px, 0); err != nil {
			return err
		}
		return tw.Close()
	})
	if err != nil {
		return "", err
	}
	defer b.close()
	go func() { _ = px.Serve(b.host.Listener()) }()
	e, err := b.host.Run(ctx, tunnel.Command{Cmd: append([]string{"/bin/sh", "-c", systemScript, "sh"}, ps.SystemPackages...), Dir: "/",
		Env: append(netEnv(), "HOME=/root"), Remove: []string{guestHome}})
	if perr := b.failure(ctx, StageSystemPackages, e, err, px); perr != nil {
		return "", perr
	}
	b.stop()
	return d.commit(ctx, b.name, tag, PackagesInfo{Key: "system", InstalledAt: time.Now().UTC(), SystemPackages: ps.SystemPackages})
}

// failure turns the end of a script into an error, or nil when it worked.
func (b *box) failure(ctx context.Context, stage string, e tunnel.Exit, err error, px *DownloadProxy) error {
	if err == nil && e.Code == 0 {
		return nil
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	b.stop()
	pe := &PrepareError{Stage: stage, ExitCode: e.Code, Output: tailText(redact.String(string(b.out.Bytes())), 32<<10)}
	if px != nil {
		for _, s := range px.Seen() {
			if strings.HasPrefix(s, "block ") {
				pe.Blocked = append(pe.Blocked, s)
			}
		}
	}
	switch {
	case ctx.Err() != nil:
		pe.TimedOut, pe.Limit = true, "time"
	case b.full.Load():
		pe.Limit = "disk"
	case px != nil && px.LimitHit():
		pe.Limit = "download size"
	case b.oom():
		pe.Limit = "memory"
	case err != nil:
		return fmt.Errorf("the container for the packages stopped early: %s",
			redact.String(strings.TrimSpace(firstLine(b.dockerr.Bytes())+" ("+err.Error()+")")))
	}
	if e.Error != "" && pe.Output == "" {
		pe.Output = redact.String(e.Error)
	}
	return pe
}

func tailText(s string, n int) string {
	if len(s) > n {
		return "...\n" + s[len(s)-n:]
	}
	return s
}

func (d *Docker) installProject(ctx context.Context, ps PrepareSpec, from string, bin []byte, out *Prepared, start time.Time) error {
	px, err := newDownloadProxy(ps.Hosts, ps.Download)
	if err != nil {
		return core.Usage("sandbox: %v", err)
	}
	defer px.Close()
	spec := Spec{CPUs: ps.CPUs, MemoryBytes: ps.MemoryBytes, Pids: ps.Pids, Timeout: ps.Timeout, Ref: ps.Ref}
	var sent []string
	b, err := d.openBox(ctx, spec, nobodyUser, from, nil, func(w io.Writer) error {
		tw := tar.NewWriter(w)
		if err := netFiles(tw, bin, px, guestNobody); err != nil {
			return err
		}
		if err := tarProject(tw, ps.WorkDir, &sent); err != nil {
			return err
		}
		return tw.Close()
	})
	if err != nil {
		return err
	}
	defer b.close()
	go func() { _ = px.Serve(b.host.Listener()) }()

	dir := path.Join(GuestWorkDir, ps.Dir)
	env := baseEnv(ps.Env)
	if strings.TrimSpace(ps.Fetch) != "" {
		fenv := append(append([]string(nil), env...), netEnv()...)
		for _, k := range sortedKeys(ps.FetchEnv) {
			fenv = append(fenv, k+"="+ps.FetchEnv[k])
		}
		e, err := b.host.Run(ctx, tunnel.Command{Cmd: withPath(ps.Path, []string{"/bin/sh", "-c", ps.Fetch}), Dir: dir, Env: fenv})
		if perr := b.failure(ctx, StagePackages, e, err, px); perr != nil {
			return perr
		}
	}
	// From here on nothing can be reached, not even a package registry.
	b.host.CloseNetwork()
	px.Close()
	info := &out.Info
	for _, s := range px.Seen() {
		if h, ok := strings.CutPrefix(s, "allow "); ok {
			info.Hosts = append(info.Hosts, strings.TrimSuffix(h, ":443"))
		} else {
			info.Blocked = append(info.Blocked, strings.TrimPrefix(s, "block "))
		}
	}
	info.Bytes = px.Bytes()
	if strings.TrimSpace(ps.Build) != "" {
		ps.log("Building with the network off")
		before := len(b.out.Bytes())
		e, err := b.host.Run(ctx, tunnel.Command{Cmd: withPath(ps.Path, []string{"/bin/sh", "-c", ps.Build}), Dir: dir, Env: env})
		if err != nil {
			return b.failure(ctx, StagePackages, e, err, nil)
		}
		if e.Code != 0 {
			info.Warning = "the packages are installed, but building the project with the network off failed: " +
				endLines(redact.String(string(b.out.Bytes()[before:])), 3)
			ps.log("%s", info.Warning)
		}
	}
	// Take the project's own files out again: every later run gets the current
	// ones, and a file deleted since must not come back. What the install
	// created stays.
	for i := range sent {
		sent[i] = path.Join(GuestWorkDir, sent[i])
	}
	e, err := b.host.Run(ctx, tunnel.Command{Cmd: []string{"/bin/sh", "-c", "rm -rf /kestiro/tmp/* 2>/dev/null; exit 0"}, Dir: "/",
		Remove: append(sent, guestHome+"/net/ca.pem", guestHome+"/net/ca.jks", guestHome+"/net")})
	if perr := b.failure(ctx, StagePackages, e, err, nil); perr != nil {
		return perr
	}
	b.stop()
	info.InstalledAt, info.Isolation = time.Now().UTC(), d.Isolation().String()
	info.Seconds = time.Since(start).Round(100 * time.Millisecond).Seconds()
	out.image, err = d.commit(ctx, b.name, out.tag, *info)
	return err
}

func endLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " / ")
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// runPrepared is step B: the packages are in the image, the current project
// files are copied over them, and there is no network of any kind.
func (d *Docker) runPrepared(ctx context.Context, spec Spec) (res Result, err error) {
	p := spec.Prepared
	if p.owner == nil || p.image == "" {
		return res, core.Usage("the packages are not installed any more; try again")
	}
	if p.owner.runtime != d.runtime {
		return res, core.Usage("the packages were installed with another kind of isolation; try again")
	}
	if err := d.Available(ctx); err != nil {
		return res, err
	}
	info := p.Info
	res = Result{ID: core.NewID("sbx"), Runner: d.Name(), Isolation: d.Isolation(), Image: info.Base, Network: NetworkNone, Packages: &info}
	env, err := resolveEnv(spec, d.cfg.LookupEnv)
	if err != nil {
		return res, err
	}
	plan := dockerPlan{name: d.containerName(res.ID), user: nobodyUser, runtime: d.runtime, podman: d.usesPodman(), env: append(baseEnv(p.env), env...)}
	defer d.remove(plan.name)
	if err := d.create(ctx, plan.createArgs(spec, p.image, withPath(p.path, spec.Cmd))); err != nil {
		return res, err
	}
	if spec.WorkDir.HostPath != "" {
		err := d.copyIn(ctx, plan.name, func(w io.Writer) error {
			tw := tar.NewWriter(w)
			if err := tarProject(tw, spec.WorkDir.HostPath, nil); err != nil {
				return err
			}
			return tw.Close()
		})
		if err != nil {
			return res, err
		}
	}
	start := []string{"start", "--attach"}
	if len(spec.Stdin) > 0 {
		start = append(start, "--interactive")
	}
	err = d.execute(ctx, spec, &res, plan.name, append(start, plan.name), nil, d.writtenIn(plan.name))
	return res, err
}

// createArgs builds the `docker create` arguments for step B. The container
// user owns only /work and /kestiro in the image, and everything it writes
// goes away with the container.
func (p dockerPlan) createArgs(spec Spec, image string, cmd []string) []string {
	a := append([]string{"create"}, p.hardened(spec, 8192)...)
	a = append(a, "--label", untilLabel(spec.Timeout))
	if len(spec.Stdin) > 0 {
		a = append(a, "--interactive")
	}
	for _, kv := range p.env {
		a = append(a, "--env", kv)
	}
	return append(append(a, "--entrypoint", "", image), cmd...)
}

// sweepNowAndThen sweeps at the first run of a program and once an hour after
// that, so reusing kept packages stays quick.
func (d *Docker) sweepNowAndThen(ctx context.Context) {
	d.mu.Lock()
	due := d.sweptAt.IsZero() || time.Since(d.sweptAt) > time.Hour
	if due {
		d.sweptAt = time.Now()
	}
	d.mu.Unlock()
	if due {
		d.sweep(ctx)
	}
}

// sweep removes containers a killed Kestiro left behind: those past the time
// written on them when they were made.
func (d *Docker) sweep(ctx context.Context) {
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, _, code, err := d.docker(sctx, nil, "ps", "--all", "--filter", "label=io.kestiro.sandbox=1", "--format", `{{.Names}}|{{.Label "io.kestiro.until"}}`)
	if err != nil || code != 0 {
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		name, until, ok := strings.Cut(strings.TrimSpace(l), "|")
		var t int64
		if _, err := fmt.Sscan(until, &t); !ok || err != nil || !strings.HasPrefix(name, d.cfg.Prefix) || time.Now().Unix() < t {
			continue
		}
		_, _, _, _ = d.docker(sctx, nil, "rm", "-f", "-v", name)
	}
}

// PackageSet is one kept result of a package step.
type PackageSet struct {
	Tag  string       `json:"tag"`
	Size string       `json:"size"`
	Info PackagesInfo `json:"info"`

	image string // image id
}

// PackageSets lists the kept results, newest first.
func (d *Docker) PackageSets(ctx context.Context) ([]PackageSet, error) {
	if err := d.Available(ctx); err != nil {
		return nil, err
	}
	out, errOut, code, err := d.docker(ctx, nil, "images", "--format", "{{.Tag}}|{{.Size}}", d.packagesRepo())
	if err != nil || code != 0 {
		return nil, fmt.Errorf("list package sets: %s", redact.String(strings.TrimSpace(firstLine(errOut))))
	}
	var sets []PackageSet
	for _, l := range strings.Split(string(out), "\n") {
		tag, size, ok := strings.Cut(strings.TrimSpace(l), "|")
		if !ok || tag == "" || tag == "<none>" {
			continue
		}
		s := PackageSet{Tag: d.packagesRepo() + ":" + tag, Size: size}
		if info, id, ok := d.storedPackages(ctx, s.Tag); ok {
			s.Info, s.image = info, id
		}
		sets = append(sets, s)
	}
	sort.SliceStable(sets, func(i, j int) bool { return sets[i].Info.InstalledAt.After(sets[j].Info.InstalledAt) })
	return sets, nil
}

// RemovePackageSets deletes kept results and returns how many went.
func (d *Docker) RemovePackageSets(ctx context.Context) (int, error) {
	sets, err := d.PackageSets(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, s := range sets {
		if _, _, code, err := d.docker(ctx, nil, "image", "rm", "-f", s.Tag); err == nil && code == 0 {
			n++
		}
	}
	d.disks.clear()
	return n, nil
}

// prune keeps the newest package sets, so disks do not fill up.
func (d *Docker) prune(ctx context.Context, keep string) {
	pctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	sets, err := d.PackageSets(pctx)
	if err != nil {
		return
	}
	for i, s := range sets {
		if i >= depsKeep && s.Tag != keep && !strings.Contains(s.Tag, ":job-") {
			_, _, _, _ = d.docker(pctx, nil, "image", "rm", s.Tag)
			d.disks.remove(s.image)
		}
	}
}
