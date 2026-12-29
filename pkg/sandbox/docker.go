// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox/tunnel"
	"github.com/codefreex/kestiro/pkg/sandbox/tunnel/helper"
)

// DockerConfig configures the Docker and gVisor runners.
type DockerConfig struct {
	// Binary is the docker CLI (default "docker" on PATH, or "podman" when
	// only Podman is installed).
	Binary string
	// CLIEnv is extra environment for the docker CLI itself (e.g. DOCKER_HOST).
	// It never reaches the container.
	CLIEnv []string
	// User is the container user (default: the host user's uid:gid on Linux
	// and macOS when not root, otherwise 65534:65534 "nobody").
	User string
	// NetHelper is a static Linux build of kestiro-net to use instead of the
	// one built into Kestiro. The helper is only used when a network access
	// list or a package download is asked for. The container itself has no
	// network either way: see package tunnel.
	NetHelper string
	// Prefix starts the name of every container and image Kestiro makes
	// (default "kestiro-", or KESTIRO_CONTAINER_PREFIX), so several
	// installations can share one engine and be told apart.
	Prefix string
	// ProbeTimeout bounds `docker info` (default 15s).
	ProbeTimeout time.Duration
	// TempDir is where throw-away copies are made (default OS temp folder).
	TempDir string
	// LookupEnv reads host variables for Spec.PassEnv (default os.LookupEnv).
	LookupEnv func(string) (string, bool)
}

// Docker runs commands in a hardened container through the docker CLI:
// --network none, --read-only root, --cap-drop ALL, no-new-privileges,
// --pids-limit, memory and CPU limits, a small noexec tmpfs for /tmp, a
// non-root user, and (for gVisor) --runtime runsc.
type Docker struct {
	cfg     DockerConfig
	runtime string // "" or "runsc"

	mu        sync.Mutex
	probedAt  time.Time
	probeErr  error
	probeDone bool
	podman    bool
	sweptAt   time.Time

	// disks are the disks virtual machines got from this engine's images.
	disks *diskStore

	// stopGrace is how long stop waits for `docker run` to return after each
	// `docker kill` before trying again (default 5s; tests shorten it).
	stopGrace time.Duration
}

// NewDocker returns the plain Docker runner.
func NewDocker(cfg DockerConfig) *Docker { return newDocker(cfg, "") }

// NewGVisor returns the Docker runner using the gVisor runtime (runsc).
func NewGVisor(cfg DockerConfig) *Docker { return newDocker(cfg, "runsc") }

func newDocker(cfg DockerConfig, rt string) *Docker {
	if cfg.Binary == "" {
		cfg.Binary = "docker"
		if _, err := exec.LookPath("docker"); err != nil {
			if _, err := exec.LookPath("podman"); err == nil {
				cfg.Binary = "podman"
			}
		}
	}
	if cfg.ProbeTimeout == 0 {
		cfg.ProbeTimeout = 15 * time.Second
	}
	if cfg.LookupEnv == nil {
		cfg.LookupEnv = os.LookupEnv
	}
	if cfg.Prefix == "" {
		cfg.Prefix = os.Getenv("KESTIRO_CONTAINER_PREFIX")
	}
	if !prefixRe.MatchString(cfg.Prefix) {
		cfg.Prefix = "kestiro-"
	}
	return &Docker{cfg: cfg, runtime: rt, stopGrace: 5 * time.Second}
}

// Name implements Runner.
func (d *Docker) Name() string {
	if d.runtime == "runsc" {
		return "gvisor"
	}
	return "docker"
}

// Isolation implements Runner.
func (d *Docker) Isolation() Level {
	if d.runtime == "runsc" {
		return LevelUserKernel
	}
	return LevelContainer
}

const probeCacheFor = 30 * time.Second

// Available implements Runner. It needs a reachable Linux Docker engine; the
// gVisor runner also needs the runsc runtime registered with it.
func (d *Docker) Available(ctx context.Context) error {
	d.mu.Lock()
	if d.probeDone && time.Since(d.probedAt) < probeCacheFor {
		err := d.probeErr
		d.mu.Unlock()
		return err
	}
	d.mu.Unlock()
	err := d.probe(ctx)
	if cerr := ctx.Err(); cerr != nil {
		// The caller gave up; that says nothing about Docker, so do not
		// remember it as the engine's state.
		return fmt.Errorf("check Docker: %w", cerr)
	}
	d.mu.Lock()
	d.probeDone, d.probedAt, d.probeErr = true, time.Now(), err
	d.mu.Unlock()
	return err
}

// engineDown matches the words of the docker command when nothing answers. A
// refused permission is something else and is shown as it is.
var engineDown = regexp.MustCompile(`(?i)failed to connect to the docker API at .*(?:cannot find the file|no such file|connection refused|actively refused)|cannot connect to the docker daemon|error during connect: .*(?:cannot find the file|actively refused)`)

func (d *Docker) probe(ctx context.Context) error {
	if _, err := exec.LookPath(d.cfg.Binary); err != nil {
		return unavailable("Docker is not installed")
	}
	pctx, cancel := context.WithTimeout(ctx, d.cfg.ProbeTimeout)
	defer cancel()
	podman := d.isPodman(pctx)
	d.mu.Lock()
	d.podman = podman
	d.mu.Unlock()
	format := "{{json .OSType}}|{{json .Runtimes}}"
	if podman {
		// Podman names its one configured runtime; shaped like Docker's list.
		format = `{{json .Host.OS}}|{"{{.Host.OCIRuntime.Name}}":{}}`
	}
	out, errOut, code, err := d.docker(pctx, nil, "info", "--format", format)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if pctx.Err() != nil {
		return unavailable("Docker did not answer within %s; start Docker and try again", d.cfg.ProbeTimeout)
	}
	if err != nil || code != 0 {
		msg := strings.TrimSpace(firstLine(errOut))
		if msg == "" || engineDown.MatchString(msg) {
			msg = d.engine() + " is installed but not running"
		}
		return unavailable("%s", redact.String(msg))
	}
	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
	var osType string
	_ = json.Unmarshal([]byte(parts[0]), &osType)
	if osType != "linux" {
		return unavailable("Docker is using %s containers; switch it to Linux containers", osType)
	}
	if d.runtime != "" {
		var rts map[string]json.RawMessage
		if len(parts) == 2 {
			_ = json.Unmarshal([]byte(parts[1]), &rts)
		}
		if _, ok := rts[d.runtime]; !ok {
			return unavailable("the gVisor runtime (runsc) is not installed in %s", d.engine())
		}
	}
	return nil
}

// isPodman recognizes Podman, also when it is installed under the name docker.
func (d *Docker) isPodman(ctx context.Context) bool {
	out, _, code, err := d.docker(ctx, nil, "--version")
	return err == nil && code == 0 && strings.Contains(strings.ToLower(string(out)), "podman")
}

func (d *Docker) engine() string {
	if d.usesPodman() {
		return "Podman"
	}
	return "Docker"
}

func (d *Docker) usesPodman() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.podman
}

// Run implements Runner.
func (d *Docker) Run(ctx context.Context, spec Spec) (res Result, err error) {
	spec, err = Normalize(spec)
	if err != nil {
		return res, err
	}
	if spec.Prepared != nil {
		return d.runPrepared(ctx, spec)
	}
	if spec.Image == "" {
		return res, core.Usage("no container image was chosen for this run")
	}
	if err := d.Available(ctx); err != nil {
		return res, err
	}
	image := d.imageRef(spec.Image)
	res = Result{ID: core.NewID("sbx"), Runner: d.Name(), Isolation: d.Isolation(), Image: spec.Image, Network: spec.Network}

	root, err := os.MkdirTemp(d.cfg.TempDir, "kestiro-sbx-")
	if err != nil {
		return res, fmt.Errorf("create a temporary folder: %w", err)
	}
	defer removeAllRetry(root)

	plan := dockerPlan{name: d.containerName(res.ID), user: d.user(), runtime: d.runtime, podman: d.usesPodman()}
	if spec.WorkDir.HostPath != "" {
		src, err := filepath.Abs(spec.WorkDir.HostPath)
		if err != nil {
			return res, fmt.Errorf("resolve project folder: %w", err)
		}
		if spec.WorkDir.Mode == MountCopy {
			cp := filepath.Join(root, "work")
			if err := copyTree(src, cp); err != nil {
				return res, err
			}
			if plan.user == nobodyUser {
				openUp(cp)
			}
			plan.workMount, plan.workRO = cp, false
		} else {
			plan.workMount, plan.workRO = src, true
		}
	}
	env, err := resolveEnv(spec, d.cfg.LookupEnv)
	if err != nil {
		return res, err
	}
	plan.env = env

	if err := d.ensureImage(ctx, image); err != nil {
		return res, err
	}
	d.pinned(ctx, image, &res)

	var egress *EgressProxy
	if spec.Network == NetworkEgressAllowlist {
		px, err := NewEgressProxy(spec.Egress)
		if err != nil {
			return res, core.Usage("sandbox: %v", err)
		}
		// Built-in helper, written next to the copy and mounted read-only.
		arch, err := d.imageArch(ctx, image)
		if err != nil {
			return res, err
		}
		bin, err := d.netHelper(arch)
		if err != nil {
			return res, err
		}
		plan.netHelper = filepath.Join(root, "kestiro-net")
		if err := os.WriteFile(plan.netHelper, bin, 0o755); err != nil { //nolint:gosec // run by the container user
			return res, fmt.Errorf("write network helper: %w", err)
		}
		_ = os.Chmod(root, 0o711) //nolint:gosec // the container user must reach the helper
		egress = px
		defer func() {
			px.Close()
			res.EgressSeen = px.Seen()
		}()
	}

	// Always remove the container, even if ctx is cancelled.
	defer d.remove(plan.name)
	spec.Image = image
	written := func(context.Context) (int64, bool) { return 0, false } // nothing on the disk can be written to
	if plan.workMount != "" && !plan.workRO {
		written = func(ctx context.Context) (int64, bool) { return folderSize(ctx, plan.workMount), true }
	}
	err = d.execute(ctx, spec, &res, plan.name, plan.runArgs(spec), egress, written)
	return res, err
}

var prefixRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}-$`)

func (d *Docker) containerName(id string) string {
	return d.cfg.Prefix + strings.TrimPrefix(id, "sbx_")
}

// packagesRepo is the local image name package sets are kept under. The
// localhost/ part makes sure an engine never looks for it on the internet.
func (d *Docker) packagesRepo() string { return "localhost/" + d.cfg.Prefix + "packages" }

func (d *Docker) remove(name string) {
	cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _, _, _ = d.docker(cctx, nil, "rm", "-f", "-v", name)
}

// maxWritten is how much one container may write to the disk, and diskEvery
// how often Kestiro looks (tests lower both).
var (
	maxWritten int64 = 10 << 30
	diskEvery        = 2 * time.Second
)

// watchDisk closes the returned channel when written grows by more than
// maxWritten. Most engines have no such limit of their own, so a hostile
// project could otherwise fill the computer's disk. It looks less often when
// looking takes long (see diskWait).
func watchDisk(ctx context.Context, written func(context.Context) (int64, bool)) <-chan struct{} {
	full := make(chan struct{})
	go func() {
		first, ok := written(ctx)
		if !ok {
			first = 0
		}
		wait := diskEvery
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			start := time.Now()
			n, ok := written(ctx)
			if ok && n-first > maxWritten && ctx.Err() == nil {
				close(full)
				return
			}
			wait = diskWait(time.Since(start))
		}
	}()
	return full
}

// diskWait is the pause after a look that took so long. Looking costs little
// that way, but a slow engine must not give a hostile project minutes to
// fill the disk, so the pause has an end.
func diskWait(took time.Duration) time.Duration {
	return max(diskEvery, min(10*took, 5*time.Second))
}

// writtenIn is what a container has written to its own file system.
func (d *Docker) writtenIn(name string) func(context.Context) (int64, bool) {
	return func(ctx context.Context) (int64, bool) {
		out, _, code, err := d.docker(ctx, nil, "inspect", "--size", "--format", "{{.SizeRw}}", name)
		n, perr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		return n, err == nil && code == 0 && perr == nil
	}
}

func folderSize(ctx context.Context, dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && e.Type().IsRegular() {
			if st, err := e.Info(); err == nil {
				n += st.Size()
			}
		}
		return nil // a file that is just being deleted
	})
	return n
}

// execute starts the container with args and waits for it, for the time
// limit or for ctx, then fills res. With egress the command itself is sent
// through the tunnel and egress decides where its connections may go.
// written says how much of the disk the run uses.
func (d *Docker) execute(ctx context.Context, spec Spec, res *Result, name string, args []string, egress *EgressProxy, written func(context.Context) (int64, bool)) error {
	stdout, stderr := newCappedBuffer(spec.OutputLimit), newCappedBuffer(spec.OutputLimit)
	cmd := d.command(context.Background(), args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	var exit atomic.Pointer[tunnel.Exit]
	var host *tunnel.Host
	var pw *io.PipeWriter
	if egress != nil {
		in, err := cmd.StdinPipe()
		if err != nil {
			return fmt.Errorf("start docker: %w", err)
		}
		pr, w := io.Pipe()
		pw = w
		cmd.Stdout = w
		h := tunnel.NewHost(pr, in, stdout, stderr)
		host = h
		go func() { _ = egress.Serve(h.Listener()) }()
		go func() {
			defer in.Close()
			e, err := h.Run(context.Background(), tunnel.Command{Cmd: spec.Cmd, Dir: GuestWorkDir,
				Env: proxyEnv(guestProxyURL, true), Stdin: spec.Stdin})
			if err == nil {
				exit.Store(&e)
			}
		}()
	} else if len(spec.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	cmd.WaitDelay = 10 * time.Second
	res.Started = time.Now()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start docker: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		if host != nil {
			pw.Close()
			<-host.Done() // every frame has been read
		}
		done <- err
	}()
	timer := time.NewTimer(spec.Timeout)
	defer timer.Stop()
	wctx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	full := watchDisk(wctx, written)
	var waitErr error
	cancelled := false
	select {
	case waitErr = <-done:
	case <-timer.C:
		res.TimedOut, res.LimitHit = true, "time"
		waitErr = d.stop(name, cmd, done)
	case <-full:
		res.LimitHit = "disk"
		waitErr = d.stop(name, cmd, done)
	case <-ctx.Done():
		cancelled = true
		waitErr = d.stop(name, cmd, done)
	}
	res.Duration = time.Since(res.Started)
	res.Stdout, res.Stderr = stdout.Bytes(), stderr.Bytes()
	res.Truncated = stdout.truncated || stderr.truncated
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if cancelled {
		return ctx.Err()
	}

	ictx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, _, code, ierr := d.docker(ictx, nil, "inspect", "--format", "{{.State.OOMKilled}}|{{.State.ExitCode}}", name)
	if ierr != nil || code != 0 {
		// The container never started: report docker's own error.
		if waitErr != nil || res.ExitCode != 0 {
			return fmt.Errorf("the container could not start: %s", redact.String(strings.TrimSpace(firstLine(stderr.Bytes()))))
		}
		return nil
	}
	f := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
	if len(f) == 2 {
		if f[0] == "true" {
			res.OOMKilled = true
			if res.LimitHit == "" {
				res.LimitHit = "memory"
			}
		}
		if n, err := strconv.Atoi(f[1]); err == nil && !res.TimedOut {
			res.ExitCode = n
		}
	}
	if e := exit.Load(); e != nil && !res.TimedOut {
		// The container's own exit code is the helper's; use the command's.
		res.ExitCode = e.Code
		if e.Error != "" && len(res.Stderr) == 0 {
			res.Stderr = []byte(redact.String(e.Error) + "\n")
		}
	} else if egress != nil && !res.TimedOut && res.ExitCode == 0 {
		res.ExitCode = -1 // the helper ended without reporting how the command did
	}
	if (res.TimedOut || res.LimitHit == "disk") && res.ExitCode == 0 {
		res.ExitCode = -1
	}
	return nil
}

const nobodyUser = "65534:65534"

func (d *Docker) user() string {
	if d.cfg.User != "" {
		return d.cfg.User
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if uid := os.Getuid(); uid > 0 {
			return fmt.Sprintf("%d:%d", uid, os.Getgid())
		}
	}
	return nobodyUser
}

// openUp makes a throw-away copy usable by the unprivileged container user.
func openUp(dir string) {
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			_ = os.Chmod(p, 0o777)
		} else if info.Mode().IsRegular() {
			_ = os.Chmod(p, info.Mode().Perm()|0o666)
		}
		return nil
	})
}

// imageRef spells an image out in full for Podman, which does not look short
// names up on Docker Hub by itself.
func (d *Docker) imageRef(image string) string {
	if !d.usesPodman() || strings.HasPrefix(image, "sha256:") {
		return image
	}
	first, rest, ok := strings.Cut(image, "/")
	switch {
	case !ok:
		return "docker.io/library/" + image
	case strings.ContainsAny(first, ".:") || first == "localhost":
		return image
	}
	return "docker.io/" + first + "/" + rest
}

// pinned records exactly which image ran, by digest when the engine knows it.
func (d *Docker) pinned(ctx context.Context, image string, res *Result) {
	if strings.Contains(image, "@sha256:") {
		return
	}
	if info, err := d.inspectImage(ctx, image); err == nil && info.Digest != "" {
		res.Image = image + "@" + info.Digest
	}
}

type imageInfo struct {
	ID, Digest, Arch string
}

func (d *Docker) inspectImage(ctx context.Context, image string) (imageInfo, error) {
	ictx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, errOut, code, err := d.docker(ictx, nil, "image", "inspect", "--format", "{{.Id}}|{{.Architecture}}|{{json .RepoDigests}}", image)
	if ctx.Err() != nil {
		return imageInfo{}, ctx.Err()
	}
	if err != nil || code != 0 {
		return imageInfo{}, fmt.Errorf("read image %s: %s", image, redact.String(strings.TrimSpace(firstLine(errOut))))
	}
	f := strings.SplitN(strings.TrimSpace(string(out)), "|", 3)
	var info imageInfo
	info.ID = f[0]
	if len(f) == 3 {
		info.Arch = f[1]
		var digests []string
		_ = json.Unmarshal([]byte(f[2]), &digests)
		for _, dg := range digests {
			if i := strings.Index(dg, "@sha256:"); i >= 0 && pinnedImageRe.MatchString(dg) {
				info.Digest = dg[i+1:]
				break
			}
		}
	}
	if info.ID != "" && !strings.HasPrefix(info.ID, "sha256:") {
		info.ID = "sha256:" + info.ID // Podman prints the bare hash
	}
	return info, nil
}

func (d *Docker) imageArch(ctx context.Context, image string) (string, error) {
	info, err := d.inspectImage(ctx, image)
	if err != nil {
		return "", err
	}
	if info.Arch == "" {
		return "", fmt.Errorf("read image %s: its processor type is not known", image)
	}
	return info.Arch, nil
}

// netHelper returns the program that connects a container to the tunnel.
func (d *Docker) netHelper(arch string) ([]byte, error) {
	if d.cfg.NetHelper != "" {
		b, err := os.ReadFile(d.cfg.NetHelper)
		if err != nil {
			return nil, core.Refused("the Kestiro network helper %s is missing; run with the network off or remove the setting", d.cfg.NetHelper)
		}
		return b, nil
	}
	b, err := helper.Binary(arch)
	if err != nil {
		return nil, core.Refused("%v", err)
	}
	return b, nil
}

func (d *Docker) ensureImage(ctx context.Context, image string) error {
	ictx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, _, code, err := d.docker(ictx, nil, "image", "inspect", "--format", "{{.Id}}", image); err == nil && code == 0 {
		return nil
	}
	// The engine downloads the image; the container itself never gets network.
	pctx, cancel2 := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel2()
	_, errOut, code, err := d.docker(pctx, nil, "pull", "--quiet", image)
	if ctx.Err() != nil {
		return fmt.Errorf("download image %s: %w", image, ctx.Err())
	}
	if pctx.Err() != nil {
		return fmt.Errorf("download image %s: it took longer than 10 minutes", image)
	}
	if err != nil || code != 0 {
		return fmt.Errorf("download image %s: %s", image, redact.String(strings.TrimSpace(firstLine(errOut))))
	}
	return nil
}

func (d *Docker) kill(name string) {
	kctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, _, _ = d.docker(kctx, nil, "kill", name)
}

// stop ends a run that hit its time limit or was cancelled, and returns the
// result of cmd.Wait. `docker kill` is retried because the limit can fire
// before the engine has created the container, when the kill finds nothing.
// If the docker CLI still has not returned, it is killed itself; the caller's
// `docker rm -f` then removes the container, so it can never outlive the run.
func (d *Docker) stop(name string, cmd *exec.Cmd, done <-chan error) error {
	for attempt := 0; attempt < 3; attempt++ {
		d.kill(name)
		select {
		case err := <-done:
			return err
		case <-time.After(d.stopGrace):
		}
	}
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	return <-done
}

func (d *Docker) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, d.cfg.Binary, args...)
	cmd.Env = append(os.Environ(), d.cfg.CLIEnv...)
	return cmd
}

// docker runs one docker CLI command and returns stdout, stderr and exit code.
func (d *Docker) docker(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, int, error) {
	cmd := d.command(ctx, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		err = nil
	}
	return out.Bytes(), errb.Bytes(), code, err
}

func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// dockerPlan is everything needed to build the `docker run` command line.
type dockerPlan struct {
	name      string
	user      string
	runtime   string
	workMount string
	workRO    bool
	env       []string
	netHelper string // host path of kestiro-net; set for a network access list
	podman    bool
}

const (
	guestHelperPath = "/.kestiro/kestiro-net"
	guestProxyPort  = 3128
	guestProxyURL   = "http://127.0.0.1:3128"
)

// hardened are the limits every container gets, whatever it runs.
func (p dockerPlan) hardened(spec Spec, files int) []string {
	mem := strconv.FormatInt(spec.MemoryBytes, 10)
	pids := spec.Pids
	if p.runtime == "runsc" {
		// Here the container engine counts gVisor's own threads too, and with
		// a small limit the command could not even start. gVisor enforces the
		// exact limit itself (nproc below); this one only bounds gVisor.
		pids = 2*spec.Pids + 100
	}
	a := []string{
		"--name", p.name,
		"--label", "io.kestiro.sandbox=1",
		"--network", "none",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(pids),
		"--memory", mem,
		"--memory-swap", mem, // no swap beyond the memory limit
		"--cpus", strconv.FormatFloat(spec.CPUs, 'f', -1, 64),
		"--tmpfs", fmt.Sprintf("/tmp:rw,nosuid,nodev,noexec,mode=1777,size=%d", int64(DefaultTmpfsBytes)),
		"--user", p.user,
		"--ipc", "private",
		"--ulimit", "core=0",
		"--ulimit", fmt.Sprintf("nofile=%d:%d", files, files),
		"--log-driver", "none",
		"--workdir", GuestWorkDir,
	}
	if spec.Ref != "" {
		a = append(a, "--label", "io.kestiro.ref="+spec.Ref)
	}
	if !p.podman {
		a = append(a, "--init") // Podman needs an extra program for this
	}
	if p.runtime != "" && !p.podman {
		a = append(a, "--runtime", p.runtime)
	}
	if p.runtime == "runsc" {
		// The programs inside gVisor are not always processes of the host (in
		// KVM mode never), so --pids-limit cannot hold them. gVisor enforces
		// this one itself. Not for other runtimes: there it counts every
		// process that user 65534 has on the whole computer.
		a = append(a, "--ulimit", fmt.Sprintf("nproc=%d:%d", spec.Pids, spec.Pids))
	}
	return a
}

// runArgs builds the hardened `docker run` arguments.
func (p dockerPlan) runArgs(spec Spec) []string {
	a := append([]string{"run"}, p.hardened(spec, 1024)...)
	a = append(a, "--read-only", "--env", "HOME=/tmp", "--env", "TMPDIR=/tmp")
	if len(spec.Stdin) > 0 || p.netHelper != "" {
		a = append(a, "--interactive")
	}
	if p.workMount != "" {
		a = append(a, "--mount", bindMount(p.workMount, GuestWorkDir, p.workRO))
	} else {
		a = append(a, "--tmpfs", GuestWorkDir+":rw,nosuid,nodev,size=67108864")
	}
	for _, kv := range p.env {
		a = append(a, "--env", kv)
	}
	if p.netHelper != "" {
		// The helper starts the command itself, once Kestiro sends it.
		return append(a, "--mount", bindMount(p.netHelper, guestHelperPath, true),
			"--entrypoint", guestHelperPath, spec.Image, "--container", "--port", strconv.Itoa(guestProxyPort))
	}
	// Clear any image entrypoint so Cmd runs exactly as given.
	a = append(a, "--entrypoint", "", spec.Image)
	return append(a, spec.Cmd...)
}

// NeedsImage reports that container runners need Spec.Image.
func (d *Docker) NeedsImage() bool { return true }

// bindMount builds a --mount value for a bind mount. Unlike --volume, which
// splits on ":", it keeps host paths containing ":" or "," intact: each
// field is CSV-quoted when needed, as docker parses --mount as CSV.
func bindMount(src, dst string, readOnly bool) string {
	field := func(kv string) string {
		if strings.ContainsAny(kv, ",\"\r\n") {
			return "\"" + strings.ReplaceAll(kv, "\"", "\"\"") + "\""
		}
		return kv
	}
	v := "type=bind," + field("source="+src) + "," + field("target="+dst)
	if readOnly {
		v += ",readonly"
	}
	return v
}
