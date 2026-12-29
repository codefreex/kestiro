// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox/guest/job"
)

func TestREQ_ENT010_FirecrackerCapabilityCheck(t *testing.T) {
	f := NewFirecracker(FirecrackerConfig{KVMDevice: filepath.Join(t.TempDir(), "no-kvm")})
	tests := []struct {
		goos string
		euid int
		want string
	}{
		{"windows", 1000, "need Linux with KVM; this computer runs Windows"},
		{"darwin", 501, "this computer runs macOS"},
		{"linux", 0, "has no KVM"},
	}
	for _, tc := range tests {
		t.Run(tc.goos, func(t *testing.T) {
			err := f.check(tc.goos, tc.euid)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// One look says everything that is missing, and how to get it.
	all := f.check("linux", 1000).Error()
	for _, want := range []string{"has no KVM", "needs root", "Firecracker and its jailer are not installed", fcReleases, "KESTIRO_FC_BIN", "no guest kernel is set (KESTIRO_FC_KERNEL)", kernelName(runtime.GOARCH)} {
		if !strings.Contains(all, want) {
			t.Errorf("the reason does not say %q:\n%s", want, all)
		}
	}
	if runtime.GOOS != "linux" {
		if err := NewFirecracker(FirecrackerConfig{}).Available(context.Background()); err == nil {
			t.Fatal("firecracker cannot be available off Linux")
		}
	}
}

func TestREQ_ENT010_FirecrackerJailAndVMConfig(t *testing.T) {
	f := NewFirecracker(FirecrackerConfig{Firecracker: "/usr/bin/firecracker", ChrootBase: "/srv/jailer"})
	for _, tc := range []struct {
		name   string
		net    NetworkMode
		egress []string
	}{
		{"no network", NetworkNone, nil},
		{"allowlist via vsock", NetworkEgressAllowlist, []string{"proxy.golang.org"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := Normalize(Spec{Purpose: PurposeVerify, Cmd: []string{"true"}, CPUs: 1.5, MemoryBytes: 256 << 20,
				Pids: 50, Network: tc.net, Egress: tc.egress})
			if err != nil {
				t.Fatal(err)
			}
			p := f.plan("kst-abc", spec)
			if want := filepath.Join("/srv/jailer", "firecracker", "kst-abc", "root"); p.chrootRoot != want {
				t.Fatalf("chroot %s want %s", p.chrootRoot, want)
			}
			if p.vcpus != 2 || p.memMiB != 256+fcGuestOverhead {
				t.Fatalf("sizing: %+v", p)
			}
			args := f.jailerArgs(p, spec)
			joined := strings.Join(args, " ")
			for _, want := range []string{"--id kst-abc", "--exec-file /usr/bin/firecracker", "--uid 65534", "--gid 65534",
				"--cgroup-version 2", "cpu.max=150000 100000", "memory.swap.max=0", "pids.max=18",
				"-- --config-file /config.json --no-api"} {
				if !strings.Contains(joined, want) {
					t.Fatalf("jailer args lack %q: %s", want, joined)
				}
			}
			cfg := p.config()
			b, _ := json.Marshal(cfg)
			var doc map[string]any
			_ = json.Unmarshal(b, &doc)
			if nics, ok := doc["network-interfaces"].([]any); !ok || len(nics) != 0 {
				t.Fatalf("the VM must have no network device: %s", b)
			}
			if !cfg.Drives[0].IsRootDevice || !cfg.Drives[0].IsReadOnly || !cfg.Drives[1].IsReadOnly || cfg.Drives[2].IsReadOnly || cfg.Drives[3].IsReadOnly {
				t.Fatalf("drive modes wrong: %+v", cfg.Drives)
			}
			if !strings.Contains(cfg.BootSource.BootArgs, " ro ") || !strings.Contains(cfg.BootSource.BootArgs, " rdinit=/sbin/kestiro-guest") ||
				!strings.HasSuffix(cfg.BootSource.BootArgs, " init=/no-initial-ram-disk-kst-abc") || cfg.BootSource.InitrdPath == "" {
				t.Fatalf("boot args: %s", cfg.BootSource.BootArgs)
			}
			if (cfg.Vsock != nil) != (tc.net == NetworkEgressAllowlist) {
				t.Fatalf("vsock only for an access list: %+v", cfg.Vsock)
			}
		})
	}
}

func TestREQ_ENT010_JobImageRoundTrip(t *testing.T) {
	proj := t.TempDir()
	os.MkdirAll(filepath.Join(proj, "src"), 0o700)
	os.WriteFile(filepath.Join(proj, "src", "main.go"), []byte("package main"), 0o600)
	os.WriteFile(filepath.Join(proj, "run.sh"), []byte("#!/bin/sh"), 0o700)
	j := GuestJob{Cmd: []string{"sh", "run.sh"}, Env: []string{"A=1"}, WorkDir: "/work", TimeoutMS: 5000,
		MemoryBytes: 64 << 20, Pids: 10, OutputLimit: 100, UID: 65534, GID: 65534}
	var img bytes.Buffer
	if err := WriteJobImage(&img, j, proj); err != nil {
		t.Fatal(err)
	}
	if img.Len()%blockAlign != 0 {
		t.Fatalf("image not block aligned: %d", img.Len())
	}
	dst := t.TempDir()
	got, err := ReadJobImage(bytes.NewReader(img.Bytes()), dst)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Cmd, " ") != "sh run.sh" || got.Pids != 10 || got.Version != JobVersion {
		t.Fatalf("job mismatch: %+v", got)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "src", "main.go")); err != nil || string(b) != "package main" {
		t.Fatalf("project not extracted: %v", err)
	}

	res := GuestResult{ExitCode: 3, Stdout: []byte("out"), Stderr: []byte("err"), OOMKilled: true, LimitHit: "memory"}
	var dev bytes.Buffer
	if err := WriteResultImage(&dev, res); err != nil {
		t.Fatal(err)
	}
	dev.Write(make([]byte, 4096)) // rest of the device is zero
	back, err := ReadResultImage(&dev, ResultImageSize(100))
	if err != nil || back.ExitCode != 3 || string(back.Stdout) != "out" || !back.OOMKilled {
		t.Fatalf("result mismatch: %+v %v", back, err)
	}
	if _, err := ReadResultImage(bytes.NewReader(make([]byte, 4096)), 1<<20); err != ErrNoResult {
		t.Fatalf("blank device must report ErrNoResult, got %v", err)
	}
}

func TestJobImageRefusesEscapes(t *testing.T) {
	tests := []struct {
		name string
		hdr  tar.Header
	}{
		{"dotdot", tar.Header{Name: "work/../../etc/passwd", Typeflag: tar.TypeReg, Mode: 0o644}},
		{"abs link", tar.Header{Name: "work/l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}},
		{"link outside", tar.Header{Name: "work/l", Typeflag: tar.TypeSymlink, Linkname: "../../etc"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			b, _ := json.Marshal(GuestJob{Version: JobVersion, Cmd: []string{"true"}})
			tw.WriteHeader(&tar.Header{Name: jobEntry, Size: int64(len(b)), Mode: 0o600, Typeflag: tar.TypeReg})
			tw.Write(b)
			tw.WriteHeader(&tc.hdr)
			tw.Close()
			if _, err := ReadJobImage(&buf, t.TempDir()); err == nil {
				t.Fatal("escape accepted")
			}
		})
	}
}

func TestFirecrackerConfigFromEnv(t *testing.T) {
	t.Setenv("KESTIRO_FC_KERNEL", "/k")
	t.Setenv("KESTIRO_FC_ROOTFS", "/r")
	t.Setenv("KESTIRO_FC_UID", "1234")
	c := FirecrackerConfigFromEnv()
	f := NewFirecracker(c)
	if f.cfg.Kernel != "/k" || f.cfg.RootFS != "/r" || f.cfg.UID != 1234 || f.cfg.GID != 65534 || f.cfg.BootGrace != 20*time.Second {
		t.Fatalf("config: %+v", f.cfg)
	}
}

// Regression: the host copied the guest's report as is. Code that takes over
// the guest agent could return output far beyond the limit, an invented
// limit name, or a huge error text. applyGuestResult bounds all three.
func TestApplyGuestResultDistrustsGuest(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 5000)
	tests := []struct {
		name      string
		gr        GuestResult
		hard      bool
		wantErr   string
		wantOut   int
		wantTrunc bool
		wantLimit string
		wantTO    bool
	}{
		{"normal", GuestResult{ExitCode: 3, Stdout: []byte("ok")}, false, "", 2, false, "", false},
		{"output beyond limit is cut", GuestResult{Stdout: big, Stderr: big}, false, "", 1024, true, "", false},
		{"unknown limit dropped", GuestResult{LimitHit: "<script>"}, false, "", 0, false, "", false},
		{"disk limit kept", GuestResult{LimitHit: "disk", ExitCode: 0}, false, "", 0, false, "disk", false},
		{"known limit kept", GuestResult{LimitHit: "pids"}, false, "", 0, false, "pids", false},
		{"oom implies memory", GuestResult{OOMKilled: true}, false, "", 0, false, "memory", false},
		{"host hard timeout", GuestResult{}, true, "", 0, false, "time", true},
		{"error shortened", GuestResult{Error: strings.Repeat("e", 5000)}, false, "could not run", 0, false, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var res Result
			err := applyGuestResult(&res, tc.gr, 1024, tc.hard)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || len(err.Error()) > 700 {
					t.Fatalf("error %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Stdout) != tc.wantOut || len(res.Stderr) > 1024 || res.Truncated != tc.wantTrunc ||
				res.LimitHit != tc.wantLimit || res.TimedOut != tc.wantTO {
				t.Fatalf("got out=%d err=%d trunc=%v limit=%q timedout=%v", len(res.Stdout), len(res.Stderr),
					res.Truncated, res.LimitHit, res.TimedOut)
			}
			if (res.LimitHit == "disk" || res.TimedOut) && res.ExitCode == 0 {
				t.Fatal("a run ended by a limit looks like a success")
			}
		})
	}
}

// The jailer does not look on the PATH, and it names its folders after the
// file behind a link. A setup that follows the guide has both.
func TestREQ_ENT010_ProgramsAreFoundAsTheGuideSays(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs programs with an execute bit and links; virtual machines run on Linux only")
	}
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) string {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	real, err := filepath.EvalSymlinks(write("release/firecracker-v1.19.0-x86_64", "#!/bin/sh\n", 0o700))
	if err != nil {
		t.Fatal(err)
	}
	write("bin/jailer", "#!/bin/sh\n", 0o700)
	for name, to := range map[string]string{"bin/firecracker": real} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", filepath.Join(dir, "bin"))
	kernels := map[string]string{"amd64": "\x7fELF and the rest", "arm64": strings.Repeat("\x00", 56) + "ARM\x64 and the rest"}
	for arch, text := range kernels {
		for other := range kernels {
			if got := kernelFile(write("kernel", text, 0o600), other); got != (arch == other) {
				t.Errorf("a kernel for %s is taken for one for %s: %v", arch, other, got)
			}
		}
	}
	kernel, mark := write("vmlinux", kernels[runtime.GOARCH], 0o600), write("cgroup.controllers", "cpu", 0o600)
	base := FirecrackerConfig{ChrootBase: "/srv/jailer", KVMDevice: write("kvm", "", 0o600), Kernel: kernel, cgroupMark: mark}
	f := NewFirecracker(base)
	if m := f.missing("linux", 0); len(m) != 0 {
		t.Fatalf("nothing is missing, but: %q", m)
	}
	spec, err := Normalize(Spec{Purpose: PurposeVerify, Cmd: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	p := f.plan("kst-abc", spec)
	args := strings.Join(f.jailerArgs(p, spec), " ")
	if !strings.Contains(args, "--exec-file "+real+" ") || p.chrootRoot != filepath.Join("/srv/jailer", filepath.Base(real), "kst-abc", "root") ||
		f.cgroups() != filepath.Join("/sys/fs/cgroup", filepath.Base(real)) {
		t.Fatalf("%s\n%s\n%s", args, p.chrootRoot, f.cgroups())
	}
	for want, change := range map[string]func(c *FirecrackerConfig){
		"it is compressed":           func(c *FirecrackerConfig) { c.Kernel = write("vmlinuz", "MZ", 0o600) },
		"control groups version 2":   func(c *FirecrackerConfig) { c.cgroupMark = filepath.Join(dir, "none") },
		"jailer is not installed":    func(c *FirecrackerConfig) { c.Jailer = "no-such-jailer" },
		"guest kernel /no/such/file": func(c *FirecrackerConfig) { c.Kernel = "/no/such/file" },
	} {
		c := base
		change(&c)
		if m := NewFirecracker(c).missing("linux", 0); len(m) != 1 || !strings.Contains(m[0], want) {
			t.Errorf("want %q, got %q", want, m)
		}
	}
}

// A project may hold names and links that mean something else elsewhere. One
// such file must not keep the whole project from being tested.
func TestREQ_ENT010_UnusualNamesReachTheMachine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has neither such names nor links for every user")
	}
	proj := filepath.Join(t.TempDir(), "shop")
	if err := os.MkdirAll(filepath.Join(proj, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	odd := `dev-disk-by\x2dlabel.swap`
	names := []string{odd, "sp ace\n.txt", "sub/round", "sub/full", "plain"}
	for _, name := range []string{odd, "sub/a.txt", "sp ace\n.txt"} {
		if err := os.WriteFile(filepath.Join(proj, name), []byte("content"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The file systems of macOS refuse names that are not UTF-8, so no project
	// there can hold one.
	switch err := os.WriteFile(filepath.Join(proj, "\xff.txt"), []byte("content"), 0o600); {
	case err == nil:
		names = append(names, "\xff.txt")
	case !errors.Is(err, syscall.EILSEQ):
		t.Fatal(err)
	}
	for name, to := range map[string]string{"sub/round": "../../shop/sub/a.txt", "sub/full": filepath.Join(proj, "sub", "a.txt"), "plain": "sub/a.txt", "out": "/etc/hostname", "up": "../.."} {
		if err := os.Symlink(to, filepath.Join(proj, name)); err != nil {
			t.Fatal(err)
		}
	}
	for what, fill := range map[string]func(tw *tar.Writer) error{
		"a run":               func(tw *tar.Writer) error { return addTree(tw, proj) },
		"a run with packages": func(tw *tar.Writer) error { return tarProject(tw, proj, nil) },
	} {
		var img bytes.Buffer
		if _, err := job.Write(&img, GuestJob{Cmd: []string{"true"}}, fill); err != nil {
			t.Fatal(what, err)
		}
		dst := t.TempDir()
		if _, err := ReadJobImage(&img, dst); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		for _, name := range names {
			if b, err := os.ReadFile(filepath.Join(dst, name)); err != nil || string(b) != "content" {
				t.Errorf("%s: %q: %q %v", what, name, b, err)
			}
		}
		for _, name := range []string{"out", "up"} {
			if _, err := os.Lstat(filepath.Join(dst, name)); err == nil {
				t.Errorf("%s: the link %s leads out of the project", what, name)
			}
		}
	}
}
