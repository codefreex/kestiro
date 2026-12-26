// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox/guest/agent"
	"github.com/codefreex/kestiro/pkg/sandbox/guest/group"
	"github.com/codefreex/kestiro/pkg/sandbox/guest/job"
)

// FirecrackerConfig configures the microVM runner.
type FirecrackerConfig struct {
	// Firecracker is the firecracker binary (default "firecracker" on PATH).
	Firecracker string
	// Jailer is the jailer binary (default "jailer" on PATH).
	Jailer string
	// Kernel is an uncompressed guest kernel (vmlinux, on ARM Image). It needs virtio block
	// devices, ext4, overlayfs, cgroup v2 and an initial RAM disk built in,
	// and vsock for runs with a network access list.
	Kernel string
	// RootFS is an ext4 disk to use for runs when there is no container
	// engine that could make one from an image. Mounted read-only.
	RootFS string
	// ChrootBase is the jailer chroot base (default /srv/jailer). Kestiro
	// keeps the disks it makes from images in a folder of its own there.
	ChrootBase string
	// Engines make disks from container images and install packages. The
	// first one that runs is used (default: gVisor, then Docker or Podman).
	Engines []*Docker
	// UID and GID run firecracker after the jailer drops privileges
	// (default 65534).
	UID, GID int
	// KVMDevice is the KVM device (default /dev/kvm).
	KVMDevice string
	// cgroupMark exists when the computer uses control groups version 2.
	cgroupMark string
	// BootGrace is extra wall time for boot and shutdown (default 20s).
	BootGrace time.Duration
	// LookupEnv reads host variables for Spec.PassEnv (default os.LookupEnv).
	LookupEnv func(string) (string, bool)
}

// FirecrackerConfigFromEnv reads KESTIRO_FC_KERNEL, KESTIRO_FC_ROOTFS,
// KESTIRO_FC_BIN, KESTIRO_FC_JAILER, KESTIRO_FC_CHROOT, KESTIRO_FC_UID and
// KESTIRO_FC_GID.
func FirecrackerConfigFromEnv() FirecrackerConfig {
	c := FirecrackerConfig{
		Firecracker: os.Getenv("KESTIRO_FC_BIN"),
		Jailer:      os.Getenv("KESTIRO_FC_JAILER"),
		Kernel:      os.Getenv("KESTIRO_FC_KERNEL"),
		RootFS:      os.Getenv("KESTIRO_FC_ROOTFS"),
		ChrootBase:  os.Getenv("KESTIRO_FC_CHROOT"),
	}
	if v, err := strconv.Atoi(os.Getenv("KESTIRO_FC_UID")); err == nil {
		c.UID = v
	}
	if v, err := strconv.Atoi(os.Getenv("KESTIRO_FC_GID")); err == nil {
		c.GID = v
	}
	return c
}

// Firecracker runs each job in a fresh Firecracker microVM started by the
// jailer (chroot, dropped privileges, cgroup limits, seccomp). The VM has no
// network device. The project is handed over as a read-only raw block
// device, results come back on a second one. With NetworkEgressAllowlist the
// only way out is a vsock channel to the host-side allowlist proxy.
//
// The machine's disk is made from the container image of the run, or from the
// result of a package step. It is read-only; what a run writes goes to a disk
// of its own that is thrown away.
type Firecracker struct {
	cfg   FirecrackerConfig
	disks *diskStore

	mu      sync.Mutex
	sweptAt time.Time
	named   map[*jail]string // machines that run now and have a Spec.Ref
}

// NewFirecracker returns the microVM runner.
func NewFirecracker(cfg FirecrackerConfig) *Firecracker {
	if cfg.Firecracker == "" {
		cfg.Firecracker = "firecracker"
	}
	if cfg.Jailer == "" {
		cfg.Jailer = "jailer"
	}
	if cfg.ChrootBase == "" {
		cfg.ChrootBase = "/srv/jailer"
	}
	if cfg.UID == 0 {
		cfg.UID = 65534
	}
	if cfg.GID == 0 {
		cfg.GID = 65534
	}
	if cfg.KVMDevice == "" {
		cfg.KVMDevice = "/dev/kvm"
	}
	if cfg.cgroupMark == "" {
		cfg.cgroupMark = "/sys/fs/cgroup/cgroup.controllers"
	}
	if cfg.BootGrace == 0 {
		cfg.BootGrace = 20 * time.Second
	}
	if cfg.LookupEnv == nil {
		cfg.LookupEnv = os.LookupEnv
	}
	if cfg.Engines == nil {
		cfg.Engines = []*Docker{NewGVisor(DockerConfig{}), NewDocker(DockerConfig{})}
	}
	f := &Firecracker{cfg: cfg, disks: &diskStore{dir: filepath.Join(cfg.ChrootBase, "kestiro-disks")}}
	for _, d := range cfg.Engines {
		d.disks = f.disks // a disk goes when its packages go
	}
	return f
}

// Name implements Runner.
func (f *Firecracker) Name() string { return "firecracker" }

// Isolation implements Runner.
func (f *Firecracker) Isolation() Level { return LevelMicroVM }

// NeedsImage reports whether Spec.Image has to name a container image.
func (f *Firecracker) NeedsImage() bool { return f.cfg.RootFS == "" }

// Available implements Runner: Linux, a usable KVM device, root (the jailer
// needs it to chroot and set cgroups), both programs, a kernel, and something
// that makes disks. The reason names everything that is missing at once.
func (f *Firecracker) Available(ctx context.Context) error {
	missing := f.missing(runtime.GOOS, os.Geteuid())
	if runtime.GOOS == "linux" && f.cfg.RootFS == "" {
		if _, err := f.engine(ctx); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("check Docker: %w", ctx.Err())
			}
			missing = append(missing, "the disk of a virtual machine is made from a container image, and that needs Docker or Podman ("+
				reason(err)+"); start one, or set KESTIRO_FC_ROOTFS to an ext4 disk of your own")
		}
	}
	if len(missing) > 0 {
		return unavailable("%s", strings.Join(missing, "; "))
	}
	return nil
}

func (f *Firecracker) check(goos string, euid int) error {
	if m := f.missing(goos, euid); len(m) > 0 {
		return unavailable("%s", strings.Join(m, "; "))
	}
	return nil
}

const fcReleases = "https://github.com/firecracker-microvm/firecracker/releases"

// missing lists what this computer lacks, and how to get it.
func (f *Firecracker) missing(goos string, euid int) []string {
	if goos != "linux" {
		return []string{fmt.Sprintf("virtual machines need Linux with KVM; this computer runs %s", goosName(goos))}
	}
	var m []string
	add := func(format string, a ...any) { m = append(m, fmt.Sprintf(format, a...)) }
	kvm, err := os.OpenFile(f.cfg.KVMDevice, os.O_RDWR, 0)
	switch {
	case err == nil:
		kvm.Close()
	case errors.Is(err, os.ErrNotExist):
		add("this Linux machine has no KVM (%s is missing); enable virtualization or use a bare-metal or nested-virtualization host", f.cfg.KVMDevice)
	case euid == 0:
		add("cannot open %s: %v", f.cfg.KVMDevice, err)
	}
	if euid != 0 {
		add("starting virtual machines needs root (the jailer sets up the chroot and limits)")
	}
	_, fcErr := findProgram(f.cfg.Firecracker)
	_, jailErr := exec.LookPath(f.cfg.Jailer)
	get := "; both are in one download for each release at " + fcReleases + ". Put them on the PATH, or set KESTIRO_FC_BIN and KESTIRO_FC_JAILER"
	switch {
	case fcErr != nil && jailErr != nil:
		add("Firecracker and its jailer are not installed (%s and %s not found)%s", f.cfg.Firecracker, f.cfg.Jailer, get)
	case fcErr != nil:
		add("Firecracker is not installed (%s not found)%s", f.cfg.Firecracker, get)
	case jailErr != nil:
		add("the Firecracker jailer is not installed (%s not found)%s", f.cfg.Jailer, get)
	}
	if !regularFile(f.cfg.cgroupMark) {
		add("this Linux does not use control groups version 2, which set the limits of a virtual machine; use a newer system, or start this one with systemd.unified_cgroup_hierarchy=1")
	}
	kernel := fmt.Sprintf("; use an uncompressed Linux kernel (%s) of version 5.10 or later for guests. Firecracker's getting started guide links ready ones", kernelName(runtime.GOARCH))
	if f.cfg.Kernel == "" {
		add("no guest kernel is set (KESTIRO_FC_KERNEL)%s", kernel)
	} else if !regularFile(f.cfg.Kernel) {
		add("the guest kernel %s is missing (KESTIRO_FC_KERNEL)%s", f.cfg.Kernel, kernel)
	} else if !kernelFile(f.cfg.Kernel, runtime.GOARCH) {
		add("the guest kernel %s cannot be started: it is compressed, or no kernel (KESTIRO_FC_KERNEL)%s", f.cfg.Kernel, kernel)
	}
	if f.cfg.RootFS != "" && !regularFile(f.cfg.RootFS) {
		add("the disk %s is missing (KESTIRO_FC_ROOTFS)", f.cfg.RootFS)
	}
	return m
}

func regularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// kernelName is what the kernel that Firecracker starts is called where
// kernels are built: it takes another kind of file on ARM.
func kernelName(arch string) string {
	if arch == "arm64" {
		return "Image"
	}
	return "vmlinux"
}

// kernelFile is false for a file that can be read and is something else.
func kernelFile(p, arch string) bool {
	f, err := os.Open(p)
	if err != nil {
		return true
	}
	defer f.Close()
	at, mark := int64(0), "\x7fELF"
	if arch == "arm64" {
		at, mark = 56, "ARM\x64"
	}
	b := make([]byte, len(mark))
	_, err = f.ReadAt(b, at)
	return err == nil && string(b) == mark
}

// findProgram returns the full path of a program with every link resolved.
// The jailer does not search the PATH, and it names its folder and control
// group after the file that a link leads to.
func findProgram(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	if p, err = filepath.Abs(p); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// program is the Firecracker that the jailer starts.
func (f *Firecracker) program() string {
	if p, err := findProgram(f.cfg.Firecracker); err == nil {
		return p
	}
	return f.cfg.Firecracker
}

// engine is the container engine that makes disks and installs packages.
func (f *Firecracker) engine(ctx context.Context) (*Docker, error) {
	err := unavailable("no container engine is set up")
	for _, d := range f.cfg.Engines {
		if err = d.Available(ctx); err == nil {
			return d, nil
		}
	}
	return nil, err
}

// CanPrepare says whether packages can be installed here and now.
func (f *Firecracker) CanPrepare(ctx context.Context) error {
	_, err := f.engine(ctx)
	return err
}

// Prepare implements Preparer. Packages are installed in a container, with
// the same limits and the same filtered downloads as for a run in a
// container; the result becomes the disk of virtual machines.
func (f *Firecracker) Prepare(ctx context.Context, ps PrepareSpec) (*Prepared, error) {
	if err := f.Available(ctx); err != nil {
		return nil, err
	}
	d, err := f.engine(ctx)
	if err != nil {
		return nil, err
	}
	p, err := d.Prepare(ctx, ps)
	if err != nil {
		return nil, err
	}
	if _, err := f.disks.link(ctx, p.diskOrder(ps.log), ""); err != nil {
		p.Discard(ctx)
		return nil, err
	}
	return p, nil
}

func (p *Prepared) diskOrder(log func(string, ...any)) diskOrder {
	return diskOrder{engine: p.owner, image: p.image, name: p.Info.Base + " with the project's packages", job: p.fresh, log: log}
}

func goosName(goos string) string {
	switch goos {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	}
	return goos
}

// fcConfig is the Firecracker --config-file document.
type fcConfig struct {
	BootSource    fcBoot         `json:"boot-source"`
	Drives        []fcDrive      `json:"drives"`
	MachineConfig fcMachine      `json:"machine-config"`
	Vsock         *fcVsock       `json:"vsock,omitempty"`
	Network       []any          `json:"network-interfaces"`
	Logger        map[string]any `json:"logger,omitempty"`
}

type fcBoot struct {
	KernelImagePath string `json:"kernel_image_path"`
	InitrdPath      string `json:"initrd_path"`
	BootArgs        string `json:"boot_args"`
}

type fcDrive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
}

type fcMachine struct {
	VCPUCount  int  `json:"vcpu_count"`
	MemSizeMiB int  `json:"mem_size_mib"`
	SMT        bool `json:"smt"`
}

type fcVsock struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}

const (
	// rdinit is the agent in the initial RAM disk. A kernel that cannot use
	// one would start init from the disk instead, and what is on the disk may
	// be hostile: no image has a program of the name that bootArgs adds.
	fcBootArgs        = "console=ttyS0 reboot=k panic=1 pci=off nomodule ro quiet i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd rdinit=" + agentPath
	fcGuestOverhead   = 128 // MiB for the guest kernel and agent on top of the job's memory
	fcVMMOverheadMiB  = 128 // MiB for the firecracker process itself (cgroup limit)
	fcEgressVsockPort = 1080
	guestNobody       = 65534
	guestHostName     = "kestiro"
)

// vmPlan is the computed layout of one microVM run.
type vmPlan struct {
	id         string
	chrootRoot string // <base>/firecracker/<id>/root
	vcpus      int
	memMiB     int
	outSize    int64
	reportAt   int64 // place on the result disk for the running commands
	scratch    int64 // size of the disk for what the run writes
	egress     bool
}

func (f *Firecracker) plan(id string, spec Spec) vmPlan {
	vcpus := int(math.Ceil(spec.CPUs))
	if vcpus < 1 {
		vcpus = 1
	}
	if vcpus > 32 {
		vcpus = 32
	}
	memMiB := int((spec.MemoryBytes+(1<<20)-1)>>20) + fcGuestOverhead
	if spec.MemoryBytes > 1<<30 {
		// The kernel's own notes about memory grow with the memory.
		memMiB += int((spec.MemoryBytes - 1<<30) >> 25)
	}
	p := vmPlan{
		id:         id,
		chrootRoot: filepath.Join(f.jails(), id, "root"),
		vcpus:      vcpus,
		memMiB:     memMiB,
		outSize:    ResultImageSize(spec.OutputLimit),
		egress:     spec.Network == NetworkEgressAllowlist,
	}
	if spec.Ref != "" {
		p.reportAt = p.outSize
		p.outSize += job.ReportSize
	}
	return p
}

func (p vmPlan) config() fcConfig {
	c := fcConfig{
		BootSource: fcBoot{KernelImagePath: "/vmlinux", InitrdPath: "/agent.cpio", BootArgs: fcBootArgs + " init=/no-initial-ram-disk-" + p.id},
		Drives: []fcDrive{
			{DriveID: "rootfs", PathOnHost: "/rootfs.ext4", IsRootDevice: true, IsReadOnly: true},
			{DriveID: "job", PathOnHost: "/job.img", IsReadOnly: true},
			{DriveID: "out", PathOnHost: "/out.img", IsReadOnly: false},
			{DriveID: "scratch", PathOnHost: "/scratch.ext4", IsReadOnly: false},
		},
		MachineConfig: fcMachine{VCPUCount: p.vcpus, MemSizeMiB: p.memMiB, SMT: false},
		Network:       []any{}, // no network device, ever
	}
	if p.egress {
		c.Vsock = &fcVsock{GuestCID: 3, UDSPath: "/v.sock"}
	}
	return c
}

// jailerArgs builds the jailer command line.
func (f *Firecracker) jailerArgs(p vmPlan, spec Spec) []string {
	quota := int64(spec.CPUs * 100000)
	if quota < 1000 {
		quota = 1000
	}
	return []string{
		"--id", p.id,
		"--exec-file", f.program(),
		"--uid", strconv.Itoa(f.cfg.UID),
		"--gid", strconv.Itoa(f.cfg.GID),
		"--chroot-base-dir", f.cfg.ChrootBase,
		"--cgroup-version", "2",
		"--cgroup", "memory.max=" + strconv.FormatInt(int64(p.memMiB+fcVMMOverheadMiB)<<20, 10),
		"--cgroup", "memory.swap.max=0",
		"--cgroup", fmt.Sprintf("cpu.max=%d 100000", quota),
		"--cgroup", "pids.max=" + strconv.Itoa(p.vcpus+16),
		"--resource-limit", "no-file=256",
		"--resource-limit", "fsize=" + strconv.FormatInt(max(p.outSize, p.scratch)+(1<<20), 10),
		"--",
		"--config-file", "/config.json",
		"--no-api",
		"--level", "Error",
	}
}

// Run implements Runner.
func (f *Firecracker) Run(ctx context.Context, spec Spec) (res Result, err error) {
	spec, err = Normalize(spec)
	if err != nil {
		return res, err
	}
	if spec.Prepared != nil && (spec.Prepared.owner == nil || spec.Prepared.image == "") {
		return res, core.Usage("the packages are not installed any more; try again")
	}
	if err := f.Available(ctx); err != nil {
		return res, err
	}
	res = Result{ID: core.NewID("sbx"), Runner: f.Name(), Isolation: f.Isolation(), Network: spec.Network}
	j, err := f.newJail("kst-" + strings.TrimPrefix(res.ID, "sbx_"))
	if err != nil {
		return res, err
	}
	defer j.close()
	p := f.plan(j.id, spec)

	gj := GuestJob{
		Cmd: spec.Cmd, Env: []string{"HOSTNAME=" + guestHostName}, WorkDir: GuestWorkDir,
		TimeoutMS: spec.Timeout.Milliseconds(), MemoryBytes: spec.MemoryBytes, Pids: spec.Pids,
		CPUs: spec.CPUs, OutputLimit: spec.OutputLimit, Stdin: spec.Stdin,
		UID: guestNobody, GID: guestNobody, ReportAt: p.reportAt,
	}
	env, err := resolveEnv(spec, f.cfg.LookupEnv)
	if err != nil {
		return res, err
	}
	imageEnv, err := f.rootDisk(ctx, spec, filepath.Join(j.root, "rootfs.ext4"), &res)
	if err != nil {
		return res, err
	}
	gj.Env = append(gj.Env, imageEnv...)
	pack := addTree
	if pk := spec.Prepared; pk != nil {
		// As runPrepared does it for a container.
		gj.Env = append(gj.Env, baseEnv(pk.env)...)
		gj.Cmd, gj.Files = withPath(pk.path, spec.Cmd), 8192
		pack = func(tw *tar.Writer, dir string) error { return tarProject(tw, dir, nil) }
	} else {
		gj.Env = append(gj.Env, "HOME=/tmp", "TMPDIR=/tmp")
		gj.ReadOnlyRoot, gj.ReadOnly = true, spec.WorkDir.Mode == MountReadOnly
	}
	gj.Env = append(gj.Env, env...)
	var fill func(*tar.Writer) error
	if dir := spec.WorkDir.HostPath; dir != "" {
		fill = func(tw *tar.Writer) error { return pack(tw, dir) }
	}
	if p.egress {
		gj.EgressVsockPort, gj.ProxyPort = fcEgressVsockPort, guestProxyPort
		gj.Env = append(gj.Env, proxyEnv(guestProxyURL, true)...)
	}
	jobSize, err := f.jobDisks(ctx, j, &p, gj, spec.WorkDir.HostPath, fill)
	if err != nil {
		return res, err
	}
	if err := f.bootFiles(j, p); err != nil {
		return res, fmt.Errorf("prepare the virtual machine: %w", err)
	}

	if p.egress {
		px, err := NewEgressProxy(spec.Egress)
		if err != nil {
			return res, core.Usage("sandbox: %v", err)
		}
		sock := filepath.Join(j.root, "v.sock_"+strconv.Itoa(fcEgressVsockPort))
		ln, err := net.Listen("unix", sock)
		if err != nil {
			return res, fmt.Errorf("start network filter: %w", err)
		}
		_ = os.Chown(sock, f.cfg.UID, f.cfg.GID)
		go func() { _ = px.Serve(ln) }()
		defer func() {
			px.Close()
			res.EgressSeen = px.Seen()
		}()
	}

	console := newCappedBuffer(64 << 10)
	cmd := exec.Command(f.cfg.Jailer, f.jailerArgs(p, spec)...) //nolint:gosec // the configured program
	cmd.Stdout, cmd.Stderr = console, console
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = 5 * time.Second
	res.Started = time.Now()
	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("start virtual machine: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if spec.Ref != "" {
		defer f.watch(j, spec.Ref, p.reportAt)()
	}
	// The guest keeps the time limit itself. This one is for a guest that
	// does not, and leaves time to start and to unpack the project.
	timer := time.NewTimer(spec.Timeout + f.cfg.BootGrace + time.Duration(jobSize>>25)*time.Second)
	defer timer.Stop()
	hardTimeout, cancelled := false, false
	select {
	case <-done:
	case <-timer.C:
		hardTimeout = true
	case <-ctx.Done():
		cancelled = true
	}
	if hardTimeout || cancelled {
		// The machine has a user of its own by now. A service that may not
		// end processes of other users can still end the control group.
		if cmd.Process.Kill() != nil {
			group.Kill(j.cgroup)
		}
		<-done
	}
	res.Duration = time.Since(res.Started)
	if cancelled {
		return res, ctx.Err()
	}

	out, err := os.Open(filepath.Join(j.root, "out.img"))
	if err != nil {
		return res, fmt.Errorf("read result: %w", err)
	}
	defer out.Close()
	gr, err := ReadResultImage(out, ResultImageSize(spec.OutputLimit))
	if err != nil {
		if hardTimeout {
			res.TimedOut, res.LimitHit, res.ExitCode = true, "time", -1
			return res, nil
		}
		return res, bootError(err, console.Bytes())
	}
	err = applyGuestResult(&res, gr, spec.OutputLimit, hardTimeout)
	return res, err
}

// rootDisk puts the read-only disk of a run at dst and returns the variables
// its image sets.
func (f *Firecracker) rootDisk(ctx context.Context, spec Spec, dst string, res *Result) ([]string, error) {
	if p := spec.Prepared; p != nil {
		info := p.Info
		res.Image, res.Packages = info.Base, &info
		disk, err := f.disks.link(ctx, p.diskOrder(nil), dst)
		return disk.Env, err
	}
	d, err := f.engine(ctx)
	if spec.Image == "" || err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if f.cfg.RootFS == "" {
			return nil, core.Usage("no container image was chosen for this run")
		}
		if err := linkOrCopy(f.cfg.RootFS, dst); err != nil {
			return nil, fmt.Errorf("prepare the disk of the virtual machine: %w", err)
		}
		return nil, nil
	}
	image := d.imageRef(spec.Image)
	res.Image = spec.Image
	if err := d.ensureImage(ctx, image); err != nil {
		return nil, err
	}
	d.pinned(ctx, image, res)
	base, err := d.inspectImage(ctx, image)
	if err != nil {
		return nil, err
	}
	disk, err := f.disks.link(ctx, diskOrder{engine: d, image: base.ID, name: res.Image}, dst)
	return disk.Env, err
}

// jobDisks makes the three disks that belong to this run alone: the job with
// the project, the one for the result, and the empty one for what it writes.
// It returns the size of the first.
func (f *Firecracker) jobDisks(ctx context.Context, j *jail, p *vmPlan, gj GuestJob, project string, fill func(*tar.Writer) error) (size int64, err error) {
	if project != "" {
		size = folderSize(ctx, project)
	}
	if gj.DiskLimit, err = f.writeLimit(size); err != nil {
		return 0, err
	}
	if err := f.writeOwned(filepath.Join(j.root, "job.img"), 0o400, func(w *os.File) error {
		size, err = job.Write(stopWriter{ctx, w}, gj, fill)
		return err
	}); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, fmt.Errorf("prepare job: %w", err)
	}
	if err := f.writeOwned(filepath.Join(j.root, "out.img"), 0o600, func(w *os.File) error { return w.Truncate(p.outSize) }); err != nil {
		return 0, fmt.Errorf("prepare result device: %w", err)
	}
	if err := f.writeOwned(filepath.Join(j.root, "scratch.ext4"), 0o600, func(w *os.File) (err error) {
		p.scratch, err = scratchDisk(w, size+gj.DiskLimit)
		return err
	}); err != nil {
		return 0, fmt.Errorf("prepare the disk for the run: %w", err)
	}
	return size, nil
}

// stopWriter ends a long copy when the run is stopped.
type stopWriter struct {
	ctx context.Context
	w   io.Writer
}

func (s stopWriter) Write(b []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	return s.w.Write(b)
}

// minWritten is the least a run must be able to write to be worth starting.
const minWritten = 512 << 20

// writeLimit is how much a run may write to its disk: maxWritten, or less on
// a computer that has less room. project is stored twice, once as the job and
// once on the run's disk.
func (f *Firecracker) writeLimit(project int64) (int64, error) {
	free, ok := freeSpace(f.cfg.ChrootBase)
	if !ok {
		return maxWritten, nil
	}
	room := free - diskReserve - 2*project
	if room < min(minWritten, maxWritten) {
		return 0, fmt.Errorf("%w, which is too little to run the project", noRoom(f.cfg.ChrootBase, free))
	}
	return min(maxWritten, room), nil
}

// bootFiles puts the kernel, the agent and the settings in place.
func (f *Firecracker) bootFiles(j *jail, p vmPlan) error {
	if err := linkOrCopy(f.cfg.Kernel, filepath.Join(j.root, "vmlinux")); err != nil {
		return err
	}
	bin, err := agent.Binary(runtime.GOARCH)
	if err != nil {
		return err
	}
	if err := f.writeOwned(filepath.Join(j.root, "agent.cpio"), 0o400, func(w *os.File) error { return writeInitrd(w, bin) }); err != nil {
		return err
	}
	cfg, err := json.MarshalIndent(p.config(), "", "  ")
	if err != nil {
		return err
	}
	return f.writeOwned(filepath.Join(j.root, "config.json"), 0o400, func(w *os.File) error {
		_, err := w.Write(cfg)
		return err
	})
}

// bootError explains a machine that ended without a result.
func bootError(err error, console []byte) error {
	text := string(console)
	switch {
	case strings.Contains(text, "/no-initial-ram-disk-"), strings.Contains(text, "Cannot open root device"), strings.Contains(text, "Unable to mount root fs"):
		return errors.New("the guest kernel cannot start from an initial RAM disk; use a kernel built with CONFIG_BLK_DEV_INITRD (KESTIRO_FC_KERNEL)")
	}
	return fmt.Errorf("%w (virtual machine output: %s)", err, redact.String(strings.TrimSpace(lastLines(console, 5))))
}

// jail is the folder of one machine, with everything the machine can see.
type jail struct {
	id     string
	dir    string
	root   string
	cgroup string
	report int64 // see vmPlan.reportAt
	unlock func()
	calm   func() // tells the guard that nothing is left to do
}

func (f *Firecracker) jails() string {
	return filepath.Join(f.cfg.ChrootBase, filepath.Base(f.program()))
}

func (f *Firecracker) cgroups() string {
	return filepath.Join("/sys/fs/cgroup", filepath.Base(f.program()))
}

// newJail makes the folder. From here on the machine and its files go away
// even when Kestiro is killed.
func (f *Firecracker) newJail(id string) (*jail, error) {
	f.sweepNowAndThen()
	j := &jail{id: id, dir: filepath.Join(f.jails(), id), cgroup: filepath.Join(f.cgroups(), id)}
	j.root = filepath.Join(j.dir, "root")
	if err := os.MkdirAll(j.root, 0o700); err != nil {
		return nil, fmt.Errorf("create virtual machine folder: %w", err)
	}
	fail := func(err error) (*jail, error) {
		j.close()
		return nil, fmt.Errorf("prepare virtual machine folder: %w", err)
	}
	var err error
	if j.unlock, err = lockFile(context.Background(), filepath.Join(j.dir, "in-use")); err != nil {
		return fail(err)
	}
	if j.calm, err = startGuard(j.cgroup, j.dir); err != nil {
		return fail(err)
	}
	if err := os.Chown(j.root, f.cfg.UID, f.cfg.GID); err != nil {
		return fail(err)
	}
	return j, nil
}

// close ends the machine if it still runs and removes everything of it.
func (j *jail) close() {
	removeCgroup(j.cgroup)
	removeAllRetry(j.dir)
	if j.unlock != nil {
		j.unlock()
	}
	if j.calm != nil {
		j.calm()
	}
}

// removeCgroup ends what is left in a cgroup and removes it.
func removeCgroup(dir string) {
	for range 50 {
		if _, err := os.Lstat(dir); err != nil {
			return
		}
		group.Kill(dir)
		if os.Remove(dir) == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// sweepNowAndThen removes machines whose Kestiro is gone, for example after a
// power cut. The lock says whether somebody still uses one.
func (f *Firecracker) sweepNowAndThen() {
	f.mu.Lock()
	due := f.sweptAt.IsZero() || time.Since(f.sweptAt) > time.Hour
	if due {
		f.sweptAt = time.Now()
	}
	f.mu.Unlock()
	if due {
		f.sweep(10 * time.Minute)
	}
}

func (f *Firecracker) sweep(age time.Duration) {
	// The folder has the version of Firecracker in its name when the file has,
	// so what an older one left is somewhere else than the machines of today.
	dirs, _ := filepath.Glob(filepath.Join(f.cfg.ChrootBase, "*", "kst-*"))
	for _, dir := range dirs {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || time.Since(st.ModTime()) < age {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 0)
		unlock, err := lockFile(ctx, filepath.Join(dir, "in-use"))
		cancel()
		if err != nil {
			continue
		}
		removeCgroup(filepath.Join("/sys/fs/cgroup", filepath.Base(filepath.Dir(dir)), filepath.Base(dir)))
		removeAllRetry(dir)
		unlock()
	}
}

// applyGuestResult copies what the guest reported into res. The guest is
// untrusted (code inside it may have taken over the agent), so every field
// is bounded: output is cut to the run's output limit, the limit name must
// be one Kestiro knows, and the error text is shortened and masked.
func applyGuestResult(res *Result, gr GuestResult, outputLimit int, hardTimeout bool) error {
	if gr.Error != "" {
		msg := strings.ToValidUTF8(gr.Error, "?")
		if len(msg) > 500 {
			msg = msg[:500] + "..."
		}
		return fmt.Errorf("the virtual machine could not run the command: %s", redact.String(msg))
	}
	clip := func(b []byte) ([]byte, bool) {
		if outputLimit > 0 && len(b) > outputLimit {
			return b[:outputLimit], true
		}
		return b, false
	}
	var cutOut, cutErr bool
	res.ExitCode = gr.ExitCode
	res.Stdout, cutOut = clip(gr.Stdout)
	res.Stderr, cutErr = clip(gr.Stderr)
	res.Truncated = gr.Truncated || cutOut || cutErr
	res.TimedOut = gr.TimedOut || hardTimeout
	res.OOMKilled = gr.OOMKilled
	switch gr.LimitHit {
	case "", "time", "memory", "pids", "disk":
		res.LimitHit = gr.LimitHit
	default:
		res.LimitHit = ""
	}
	if res.TimedOut && res.LimitHit == "" {
		res.LimitHit = "time"
	}
	if res.OOMKilled && res.LimitHit == "" {
		res.LimitHit = "memory"
	}
	if (res.TimedOut || res.LimitHit == "disk") && res.ExitCode == 0 {
		res.ExitCode = -1 // ended by a limit is never a success
	}
	return nil
}

// writeOwned creates path owned by the jail user.
func (f *Firecracker) writeOwned(path string, mode os.FileMode, fill func(*os.File) error) error {
	fh, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if err := fill(fh); err != nil {
		fh.Close()
		return err
	}
	if err := fh.Close(); err != nil {
		return err
	}
	return os.Chown(path, f.cfg.UID, f.cfg.GID)
}

// linkOrCopy hard-links src to dst. It makes a copy across devices, and of a
// file that only some users can read: the jailed firecracker is another user.
func linkOrCopy(src, dst string) error {
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o004 != 0 && os.Link(src, dst) == nil {
		return nil
	}
	if err := copyFile(src, dst, st.Mode().Perm()); err != nil {
		return err
	}
	// Read-only for everyone: the jailed firecracker user must read it.
	return os.Chmod(dst, 0o444)
}

func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
