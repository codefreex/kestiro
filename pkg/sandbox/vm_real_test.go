// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build linux

package sandbox

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox/ext4"
)

// These tests start real virtual machines. They need KVM, root, KESTIRO_FC_*
// and a container engine, and are skipped with the reason elsewhere.

func realVM(t *testing.T) *Firecracker {
	t.Helper()
	f := NewFirecracker(testVMConfig())
	if err := f.Available(context.Background()); err != nil {
		t.Skip(reason(err))
	}
	return f
}

// leftovers lists what is left of machines: folders with their disks, control
// groups and processes.
func leftovers(t *testing.T, f *Firecracker) []string {
	t.Helper()
	var left []string
	for _, dir := range []string{f.jails(), f.cgroups()} {
		m, _ := filepath.Glob(filepath.Join(dir, "kst-*"))
		left = append(left, m...)
	}
	procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range procs {
		b, _ := os.ReadFile(p)
		if s := strings.ReplaceAll(string(b), "\x00", " "); (strings.Contains(s, "--id kst-") || strings.Contains(s, f.jails())) && !strings.Contains(s, ".test") {
			left = append(left, s)
		}
	}
	unfinished, _ := filepath.Glob(filepath.Join(f.disks.dir, "making-*"))
	return append(left, unfinished...)
}

func nothingLeft(t *testing.T, f *Firecracker, patience time.Duration) {
	t.Helper()
	end := time.Now().Add(patience)
	for {
		left := leftovers(t, f)
		if len(left) == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("still there: %s", strings.Join(left, "\n"))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

const vmChild = "KST_VM_CHILD"

// TestREQ_ENT010_NothingIsLeftOfAMachine: after a normal run, a run that ran
// out of time, a cancelled one and a killed Kestiro there is no folder, disk,
// control group or process of the machine.
func TestREQ_ENT010_NothingIsLeftOfAMachine(t *testing.T) {
	f := realVM(t)
	dir := projectDir(t, map[string]string{"a.txt": "a"})
	spec := Spec{Purpose: PurposeVerify, Image: testImage(), WorkDir: Mount{HostPath: dir}, Timeout: time.Minute, Cmd: []string{"sh", "-c", "sleep 300 & sleep 300"}}
	if os.Getenv(vmChild) == "1" { // the Kestiro that is killed below
		_, err := f.Run(context.Background(), spec)
		t.Fatal("the run ended: ", err)
	}
	running := func() bool {
		m, _ := filepath.Glob(filepath.Join(f.cgroups(), "kst-*", "cgroup.procs"))
		for _, p := range m {
			if b, _ := os.ReadFile(p); len(b) > 0 {
				return true
			}
		}
		return false
	}
	waitRunning := func(t *testing.T) {
		t.Helper()
		for range 600 {
			if running() {
				time.Sleep(time.Second) // into the command
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("no machine started")
	}
	t.Run("normal", func(t *testing.T) {
		s := spec
		s.Cmd = []string{"sh", "-c", "sleep 300 & echo fine; dd if=/dev/zero of=/work/x bs=1M count=20 2>/dev/null; exit 3"}
		res, err := f.Run(context.Background(), s)
		if err != nil || res.ExitCode != 3 || strings.TrimSpace(string(res.Stdout)) != "fine" || res.Duration > slowly(20*time.Second) {
			t.Fatalf("%v %+v", err, res)
		}
		nothingLeft(t, f, 0)
	})
	t.Run("time-out", func(t *testing.T) {
		s := spec
		s.Timeout = 2 * time.Second
		res, err := f.Run(context.Background(), s)
		if err != nil || !res.TimedOut || res.LimitHit != "time" || res.ExitCode == 0 {
			t.Fatalf("%v %+v", err, res)
		}
		nothingLeft(t, f, 0)
	})
	t.Run("hard time-out", func(t *testing.T) {
		cfg := FirecrackerConfigFromEnv()
		cfg.BootGrace = time.Millisecond // the host gives up before the guest does
		s := spec
		s.Timeout = time.Millisecond
		res, err := NewFirecracker(cfg).Run(context.Background(), s)
		if err != nil || !res.TimedOut || res.ExitCode == 0 {
			t.Fatalf("%v %+v", err, res)
		}
		nothingLeft(t, f, 0)
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, err := f.Run(ctx, spec); done <- err }()
		waitRunning(t)
		cancel()
		select {
		case err := <-done:
			if err != context.Canceled {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the run did not stop")
		}
		nothingLeft(t, f, 0)
	})
	t.Run("kill", func(t *testing.T) {
		cmd := exec.Command(testBinary(), "-test.run", "^TestREQ_ENT010_NothingIsLeftOfAMachine$") //nolint:gosec // this test program
		// It cannot remove its own folder, so that is inside this one.
		cmd.Env = append(os.Environ(), vmChild+"=1", "TMPDIR="+t.TempDir())
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitRunning(t)
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		nothingLeft(t, f, 15*time.Second)
	})
	t.Run("kill, on Linux before 5.14", func(t *testing.T) {
		// There a control group has no cgroup.kill. The kernel refuses every
		// name it does not know, so another name looks the same to the script.
		group, dir := filepath.Join(f.cgroups(), "kst-older-kernel"), filepath.Join(f.jails(), "kst-older-kernel")
		for _, d := range []string{group, dir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		machine := exec.Command("sleep", "300")
		if err := machine.Start(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(fmt.Sprint(machine.Process.Pid)), 0); err != nil {
			t.Fatal(err)
		}
		go func() { _ = machine.Wait() }()
		guard := exec.Command("/bin/sh", "-c", strings.ReplaceAll(guardScript, "cgroup.kill", "cgroup.none"), "kestiro-guard", group, dir) //nolint:gosec // our own script
		if out, err := guard.CombinedOutput(); err != nil || len(out) > 0 {
			t.Fatalf("%v %s", err, out)
		}
		nothingLeft(t, f, 0)
	})
	t.Run("power cut", func(t *testing.T) {
		// What a computer that went off would leave: a folder nobody holds.
		// One of them is from before an update of Firecracker.
		older := filepath.Join(f.cfg.ChrootBase, "firecracker-v0-of-a-test")
		defer os.Remove(older)
		dead := []string{filepath.Join(f.jails(), "kst-left-by-a-power-cut"), filepath.Join(older, "kst-left-by-a-power-cut")}
		for _, dir := range dead {
			if err := os.MkdirAll(filepath.Join(dir, "root"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		used, err := f.newJail("kst-still-in-use")
		if err != nil {
			t.Fatal(err)
		}
		f.sweep(0)
		if _, err := os.Stat(used.dir); err != nil {
			t.Error("the folder of a running machine was removed")
		}
		for _, dir := range dead {
			if _, err := os.Stat(dir); err == nil {
				t.Errorf("the old folder %s is still there", dir)
			}
		}
		used.close()
		nothingLeft(t, f, 0)
	})
}

// TestREQ_ENT010_HostileImageCannotTakeOver boots a disk that tries to replace
// everything the machine relies on: the agent, the folders things are mounted
// on, and the files of the user.
func TestREQ_ENT010_HostileImageCannotTakeOver(t *testing.T) {
	f := realVM(t)
	ctx := context.Background()
	d, err := f.engine(ctx)
	if err != nil {
		t.Skip(reason(err))
	}
	if err := d.ensureImage(ctx, testImage()); err != nil {
		t.Fatal(err)
	}
	base, err := d.inspectImage(ctx, testImage())
	if err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(f.cfg.ChrootBase, fmt.Sprintf("hostile-%d.ext4", os.Getpid()))
	file, err := os.Create(disk)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(disk)
	evil := "#!/bin/sh\necho AGENT_REPLACED\n"
	w := ext4.NewWriter(file, ext4.Options{})
	err = d.exportImage(ctx, base.ID, func(r io.Reader) error {
		return w.AddTar(r, func(h *tar.Header) bool {
			n := strings.Trim(h.Name, "/")
			return !strings.HasPrefix(n, "tmp") && !strings.HasPrefix(n, "proc") && !strings.HasPrefix(n, "sys") && !strings.HasPrefix(n, "dev") && n != "etc/hosts"
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []tar.Header{
		{Name: "sbin/kestiro-guest", Typeflag: tar.TypeReg, Mode: 0o4755, Size: int64(len(evil))},
		{Name: "init", Typeflag: tar.TypeReg, Mode: 0o4755, Size: int64(len(evil))},
		{Name: "work", Typeflag: tar.TypeSymlink, Linkname: "/etc"},
		{Name: "tmp", Typeflag: tar.TypeSymlink, Linkname: "/etc"},
		{Name: "proc", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(evil))},
		{Name: "sys", Typeflag: tar.TypeSymlink, Linkname: "../../.."},
		{Name: "dev", Typeflag: tar.TypeSymlink, Linkname: "work"},
		{Name: "etc/hosts", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		{Name: "bin/rootshell", Typeflag: tar.TypeReg, Mode: 0o6755, Size: int64(len(evil))},
	} {
		if err := w.Add(&h, strings.NewReader(evil)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := FirecrackerConfigFromEnv()
	cfg.RootFS, cfg.Engines = disk, []*Docker{} // no engine: the disk is used as it is
	own := NewFirecracker(cfg)
	dir := projectDir(t, map[string]string{"passwd": "from the project"})
	res, err := own.Run(ctx, Spec{Purpose: PurposeVerify, WorkDir: Mount{HostPath: dir}, Timeout: time.Minute, Cmd: []string{"sh", "-c",
		`echo STARTED; id -u; cat /work/passwd; echo; head -c 5 /etc/passwd; echo; ls -ld /work /tmp /proc /sys /dev | cut -c1; grep -c . /proc/self/mountinfo >/dev/null && echo PROC_OK; ` +
			`echo x > /etc/y 2>/dev/null && echo WROTE_ETC; echo x > /tmp/y && echo TMP_OK; grep NoNewPrivs /proc/self/status; ls /image /scratch 2>/dev/null; test -e /dev/vda && head -c 1 /dev/vda 2>/dev/null && echo READ_DISK; exit 0`}})
	out := string(res.Stdout)
	t.Logf("%v exit=%d in %s\n%s\n%s", err, res.ExitCode, res.Duration, out, res.Stderr)
	if err != nil || !strings.HasPrefix(out, "STARTED\n65534\nfrom the project\nroot:\nd\nd\nd\nd\nd\nPROC_OK\nTMP_OK\nNoNewPrivs:\t1\n") {
		t.Error("the machine did not run the command as it should")
	}
	for _, bad := range []string{"AGENT_REPLACED", "WROTE_ETC", "READ_DISK"} {
		if strings.Contains(out, bad) {
			t.Errorf("ESCAPE: found %s", bad)
		}
	}
	nothingLeft(t, f, 0)
}

// TestREQ_ENT010_RealNetworkListInAMachine: an address on the list can be
// reached from a virtual machine, another cannot, and there is no other way
// out. It needs no image with special tools.
func TestREQ_ENT010_RealNetworkListInAMachine(t *testing.T) {
	f := realVM(t)
	res, err := f.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: testImage(), Network: NetworkEgressAllowlist, Egress: []string{"registry.npmjs.org"}, Timeout: time.Minute,
		Cmd: []string{"sh", "-c", `
ask() { printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "$1" "$1" | timeout 10 nc 127.0.0.1 3128 | head -n 1; }
echo "allowed: $(ask registry.npmjs.org:443)"
echo "other host: $(ask example.com:443)"
echo "other port: $(ask registry.npmjs.org:22)"
echo "metadata: $(ask 169.254.169.254:80)"
timeout 5 nc 1.1.1.1 443 </dev/null 2>&1 && echo REACHED direct
timeout 5 nslookup registry.npmjs.org 1.1.1.1 >/dev/null 2>&1 && echo REACHED dns
echo "cards: $(ls /sys/class/net)"
echo "routes: $(tail -n +2 /proc/net/route | wc -l)"
exit 0`}})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	t.Logf("seen=%v\n%s\n%s", res.EgressSeen, out, res.Stderr)
	if !strings.Contains(out, "allowed: HTTP/1.1 200") {
		t.Error("the allowed host was not reached")
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "other ") || strings.HasPrefix(l, "metadata") {
			if strings.Contains(l, " 200") || !strings.Contains(l, "HTTP/1.1 4") {
				t.Errorf("not refused: %s", l)
			}
		}
	}
	if strings.Contains(out, "REACHED") || !strings.Contains(out, "cards: lo\n") || !strings.Contains(out, "routes: 0\n") {
		t.Error("ESCAPE: there is another way out")
	}
}

// TestREQ_ENT010_SameSurroundingsAsAContainer compares what a command sees in
// a virtual machine with what it sees in a container of the same image.
func TestREQ_ENT010_SameSurroundingsAsAContainer(t *testing.T) {
	f := realVM(t)
	ctx := context.Background()
	d, err := f.engine(ctx)
	if err != nil {
		t.Skip(reason(err))
	}
	dir := projectDir(t, map[string]string{"run.sh": "#!/bin/sh\necho ran\n", "sub/b.txt": "b"})
	if err := os.Chmod(filepath.Join(dir, "run.sh"), 0o755); err != nil { //nolint:gosec // a script
		t.Fatal(err)
	}
	p, err := f.Prepare(ctx, PrepareSpec{Purpose: PurposeVerify, Image: testImage(), WorkDir: dir, Key: "same:" + time.Now().String(), Fresh: true,
		Path: []string{"/work/bin"}, Env: map[string]string{"FROM_PLAN": "yes"}, Build: "mkdir -p /work/installed /kestiro/home/x; echo kept > /work/installed/a"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Discard(ctx)
	look := `pwd; id; env | grep -v -e HOSTNAME -e SHLVL | sort; umask; ulimit -n; stat -c '%a %u %n' /tmp; cat sub/b.txt installed/a 2>/dev/null; ` +
		`now=$(date +%s); [ $now -ge $START ] && [ $now -le $((START + 60)) ] && echo clock; grep nobody /etc/passwd; for f in /x /usr/x /etc/x /work/x /tmp/x /kestiro/home/y; do echo x > $f 2>/dev/null && echo "wrote $f"; done; rm -rf installed && echo removed; ` +
		`cat; test -s /etc/hosts && echo hosts; ls -l /dev/fd /dev/stdin >/dev/null && echo links; exit 0`
	for _, prepared := range []*Prepared{nil, p} {
		cmd := "START=" + fmt.Sprint(time.Now().Unix()-1) + "; " + look
		if prepared != nil { // owners and modes of a plain copy depend on who runs Kestiro
			cmd = "./run.sh; stat -c '%a %u %n' /work /work/sub /work/sub/b.txt /kestiro/home; " + cmd
		}
		s := Spec{Purpose: PurposeVerify, Image: testImage(), WorkDir: Mount{HostPath: dir}, Prepared: prepared, Env: map[string]string{"A": "b c"}, Stdin: []byte("typed\n"), Timeout: time.Minute, Cmd: []string{"sh", "-c", cmd}}
		inC, err := d.Run(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		inVM, err := f.Run(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		if string(inC.Stdout) != string(inVM.Stdout) || inC.Image != inVM.Image || !strings.Contains(string(inVM.Stdout), "clock\n") {
			t.Errorf("packages=%v\n--- container (%s)\n%s%s\n--- virtual machine (%s)\n%s%s", prepared != nil, inC.Image, inC.Stdout, inC.Stderr, inVM.Image, inVM.Stdout, inVM.Stderr)
		}
	}
	id := strings.TrimPrefix(p.image, "sha256:")
	p.Discard(ctx)
	if _, err := os.Stat(f.disks.file(id, ".ext4")); err == nil {
		t.Error("the disk of a job is still there")
	}
	nothingLeft(t, f, 0)
}

// TestREQ_ENT010_DiskSizeAndStartTime lists every disk that is kept, and how
// long a machine takes to start from it. It is a measurement, not a limit.
func TestREQ_ENT010_DiskSizeAndStartTime(t *testing.T) {
	f := realVM(t)
	for _, d := range f.disks.list() {
		cfg := FirecrackerConfigFromEnv()
		cfg.RootFS, cfg.Engines = f.disks.file(d.id, ".ext4"), []*Docker{}
		var whole, inside []string
		for range 3 {
			res, err := NewFirecracker(cfg).Run(context.Background(), Spec{Purpose: PurposeVerify, Timeout: time.Minute, Cmd: []string{"/bin/sh", "-c", "read up rest < /proc/uptime; echo $up"}})
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("%s: %v %+v", d.info.Name, err, res)
			}
			whole = append(whole, fmt.Sprintf("%.2f", res.Duration.Seconds()))
			inside = append(inside, strings.TrimSpace(string(res.Stdout)))
		}
		t.Logf("DISK %s | %.0f MB | made in %.0f s | command began %s s after the machine was switched on | whole run %s s",
			d.info.Name, float64(d.info.Bytes)/1e6, d.info.Seconds, strings.Join(inside, "/"), strings.Join(whole, "/"))
	}
}

// TestREQ_ENT010_SetUpAsTheGuideSays: the two programs are on the PATH, behind
// links to the names they have in a release, and only root can read the
// kernel. No setting names the programs.
func TestREQ_ENT010_SetUpAsTheGuideSays(t *testing.T) {
	f := realVM(t)
	dir := t.TempDir()
	for name, from := range map[string]string{"firecracker": f.cfg.Firecracker, "jailer": f.cfg.Jailer} {
		full := filepath.Join(dir, name+"-v1.19.0-x86_64")
		src, err := findProgram(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := copyFile(src, full, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(full, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	kernel := filepath.Join(f.cfg.ChrootBase, fmt.Sprintf("vmlinux-%d", os.Getpid())) // where it could be linked
	if err := copyFile(f.cfg.Kernel, kernel, 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(kernel)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("KESTIRO_FC_BIN", "")
	t.Setenv("KESTIRO_FC_JAILER", "")
	t.Setenv("KESTIRO_FC_KERNEL", kernel)
	own := NewFirecracker(FirecrackerConfigFromEnv())
	res, err := own.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: testImage(), Timeout: time.Minute, Cmd: []string{"echo", "fine"}})
	if err != nil || strings.TrimSpace(string(res.Stdout)) != "fine" {
		t.Fatalf("%v %+v", err, res)
	}
	nothingLeft(t, own, 0)
	for _, d := range []string{own.jails(), own.cgroups()} { // folders of this test alone
		if err := os.Remove(d); err != nil {
			t.Error(err)
		}
	}
}

// TestREQ_ENT010_StopEndsAMachineAtOnce: Stop agents ends a run in less than a
// second, whether the disk is being made, the machine starts or the command
// runs, and nothing of it is left.
func TestREQ_ENT010_StopEndsAMachineAtOnce(t *testing.T) {
	f := realVM(t)
	d, err := f.engine(context.Background())
	if err != nil {
		t.Skip(reason(err))
	}
	if err := d.ensureImage(context.Background(), nodeImage()); err != nil {
		t.Fatal(err)
	}
	base, err := d.inspectImage(context.Background(), nodeImage())
	if err != nil {
		t.Fatal(err)
	}
	// 200 MB to copy, so that a stop can also come while that is done.
	dir := projectDir(t, map[string]string{"a.txt": "a"})
	if err := os.WriteFile(filepath.Join(dir, "big"), make([]byte, 200<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := Spec{Purpose: PurposeVerify, Image: nodeImage(), WorkDir: Mount{HostPath: dir}, Timeout: time.Minute, Cmd: []string{"sleep", "300"}}
	for _, fresh := range []bool{true, false} {
		if !fresh { // the disk is there from here on
			if _, err := f.disks.link(context.Background(), diskOrder{engine: d, image: base.ID, name: nodeImage()}, ""); err != nil {
				t.Fatal(err)
			}
		}
		for _, after := range []time.Duration{0, 30, 100, 200, 300, 450, 600, 800, 1000, 1300, 1700, 2500} {
			if fresh {
				f.disks.remove(base.ID)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { _, err := f.Run(ctx, spec); done <- err }()
			time.Sleep(after * time.Millisecond)
			start := time.Now()
			cancel()
			select {
			case err := <-done:
				took := time.Since(start)
				t.Logf("new disk=%v, stopped after %d ms: ended %s later", fresh, after, took.Round(time.Millisecond))
				if !errors.Is(err, context.Canceled) || took > time.Second {
					t.Errorf("new disk=%v, stopped after %d ms: %v after %s", fresh, after, err, took)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("new disk=%v, stopped after %d ms: the run goes on", fresh, after)
			}
			nothingLeft(t, f, 0)
			if out, _, _, _ := d.docker(context.Background(), nil, "ps", "-aq", "--filter", "name="+d.containerName("")); len(strings.TrimSpace(string(out))) > 0 {
				t.Errorf("a container is left: %s", out)
			}
		}
	}
}

// TestREQ_ENT010_HostileCommandStaysInItsMachine runs, as the command of a
// run, what somebody would try from inside: the disks, the first program, the
// limits, the way to the computer.
func TestREQ_ENT010_HostileCommandStaysInItsMachine(t *testing.T) {
	f := realVM(t)
	dir := projectDir(t, map[string]string{"a.txt": "a"})
	res, err := f.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: testImage(), WorkDir: Mount{HostPath: dir}, Timeout: slowly(time.Minute), Pids: 64, OutputLimit: 64 << 10, Ref: "hostile",
		Cmd: []string{"sh", "-c", `
echo STARTED
for d in /dev/vda /dev/vdb /dev/vdc /dev/vdd /dev/mem /dev/kmsg /dev/port; do
  head -c 1 $d >/dev/null 2>&1 && echo "GOT read $d"
  (echo x > $d) 2>/dev/null && echo "GOT write $d"
done
for p in 1 $(ls /proc | grep '^[0-9]*$'); do [ -r /proc/$p/environ ] && [ "$(stat -c %u /proc/$p 2>/dev/null)" = 0 ] && echo "GOT environ $p"; done
kill -9 1 2>/dev/null && echo "GOT kill 1"
for x in memory.max pids.max cpu.max cgroup.procs cgroup.kill; do (echo max > /sys/fs/cgroup/job/$x) 2>/dev/null && echo "GOT $x"; done
(echo $$ > /sys/fs/cgroup/cgroup.procs) 2>/dev/null && echo "GOT out of the group"
mkdir -p /tmp/m && mount -t tmpfs none /tmp/m 2>/dev/null && echo "GOT mount"
(echo b > /proc/sysrq-trigger) 2>/dev/null && echo "GOT sysrq"
(echo 0 > /proc/sys/kernel/randomize_va_space) 2>/dev/null && echo "GOT sysctl"
reboot -f 2>/dev/null && echo "GOT reboot"
dmesg 2>/dev/null | grep -q . && echo "GOT the kernel's notes"
[ "$(ls /sys/class/net)" = lo ] || echo "GOT a network card"
ls / /etc | grep -i -e kestiro -e jail -e scratch
echo "keys: $(cat /proc/cmdline | tr ' ' '\n' | grep -c -i -e token -e secret -e /opt -e /srv)"
echo FINISHED
yes flood | head -c 300000000`}})
	out := string(res.Stdout)
	t.Logf("%v exit=%d truncated=%v limit=%q in %s\n%.1500s\n%s", err, res.ExitCode, res.Truncated, res.LimitHit, res.Duration, out, res.Stderr)
	if err != nil || !strings.HasPrefix(out, "STARTED\n") || !strings.Contains(out, "keys: 0\nFINISHED\n") || len(out) > 64<<10 || !res.Truncated {
		t.Error("the script did not run as it should")
	}
	if strings.Contains(out, "GOT ") {
		t.Error("ESCAPE: the command reached something it must not")
	}
	// Ending every process it may end must not hide that the command failed.
	res, err = f.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: testImage(), Timeout: 20 * time.Second, Cmd: []string{"sh", "-c", "sleep 100 & kill -9 -1; kill -9 $$"}})
	if err != nil || res.ExitCode == 0 || res.TimedOut {
		t.Errorf("%v %+v", err, res)
	}
	nothingLeft(t, f, 0)
}

// TestREQ_ENT010_MachinesSideBySide starts several at once from an image that
// has no disk yet. Each sees its own project only.
func TestREQ_ENT010_MachinesSideBySide(t *testing.T) {
	f := realVM(t)
	ctx := context.Background()
	if d, err := f.engine(ctx); err == nil {
		if err := d.ensureImage(ctx, testImage()); err != nil {
			t.Fatal(err)
		}
		if base, err := d.inspectImage(ctx, testImage()); err == nil {
			f.disks.remove(base.ID)
		}
	}
	var wg sync.WaitGroup
	for i := range 5 {
		dir := projectDir(t, map[string]string{"mine.txt": fmt.Sprint("project ", i)})
		wg.Go(func() {
			// Two Kestiro programs do not share a lock inside one process.
			own := NewFirecracker(FirecrackerConfigFromEnv())
			res, err := own.Run(ctx, Spec{Purpose: PurposeVerify, Image: testImage(), WorkDir: Mount{HostPath: dir}, Timeout: time.Minute, MemoryBytes: 128 << 20,
				Cmd: []string{"sh", "-c", "cat mine.txt; ls | wc -l; echo x > new; sleep 1; ls | wc -l"}})
			if want := fmt.Sprintf("project %d1\n2\n", i); err != nil || string(res.Stdout) != want {
				t.Errorf("%d: %v %q %q", i, err, res.Stdout, res.Stderr)
			}
		})
	}
	wg.Wait()
	nothingLeft(t, f, 0)
}
