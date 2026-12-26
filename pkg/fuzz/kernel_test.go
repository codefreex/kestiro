// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

func kernelEnv(t *testing.T) toolchain.Env {
	return toolchain.Env{
		GOOS: "linux",
		LookPath: func(n string) (string, error) {
			if n == "syz-manager" || n == "qemu-system-x86_64" {
				return "/usr/local/bin/" + n, nil
			}
			return "", exec.ErrNotFound
		},
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return []byte("QEMU emulator version 8.2.2"), nil
		},
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "syz.cfg")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const goodConfig = `{"target":"linux/amd64","http":"127.0.0.1:56741","workdir":"work","kernel_obj":"/src/linux","image":"bullseye.img","type":"qemu","vm":{"count":2}}`

func TestREQ_WP3_KernelFuzzingIsLabOnly(t *testing.T) {
	ctx := context.Background()
	cfg := writeConfig(t, goodConfig)
	cases := []struct {
		name string
		spec KernelSpec
		want string
	}{
		{"staging", KernelSpec{Config: cfg, Environment: "staging", Env: kernelEnv(t)}, "only in a lab"},
		{"production", KernelSpec{Config: cfg, Environment: "production", Env: kernelEnv(t)}, "only in a lab"},
		{"no environment", KernelSpec{Config: cfg, Env: kernelEnv(t)}, "only in a lab"},
		{"real machines", KernelSpec{Config: writeConfig(t, strings.Replace(goodConfig, `"type":"qemu"`, `"type":"isolated"`, 1)), Environment: "lab", Env: kernelEnv(t)}, "QEMU virtual machines"},
		{"open dashboard", KernelSpec{Config: writeConfig(t, strings.Replace(goodConfig, "127.0.0.1:56741", "0.0.0.0:56741", 1)), Environment: "lab", Env: kernelEnv(t)}, "127.0.0.1"},
		{"windows", KernelSpec{Config: cfg, Environment: "lab", Env: toolchain.Env{GOOS: "windows"}}, "Linux only"},
	}
	for _, c := range cases {
		_, _, err := CheckKernel(ctx, c.spec)
		if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Missing tools are named.
	_, _, err := CheckKernel(ctx, KernelSpec{Config: cfg, Environment: "lab", Env: toolchain.Env{GOOS: "linux"}})
	var me *toolchain.MissingError
	if !errors.As(err, &me) || !strings.Contains(err.Error(), "syzkaller") {
		t.Errorf("missing syzkaller: %v", err)
	}
	if _, _, err := CheckKernel(ctx, KernelSpec{Config: cfg, Environment: "lab", Env: kernelEnv(t)}); err != nil {
		t.Fatalf("lab config refused: %v", err)
	}
}

func TestKernel_RunReadsCrashesAsLeads(t *testing.T) {
	cfg := writeConfig(t, goodConfig)
	report, _ := os.ReadFile(filepath.Join("..", "binary", "crash", "testdata", "kasan-slab.txt"))
	var gotArgs []string
	spec := KernelSpec{Config: cfg, Environment: "lab", Env: kernelEnv(t), Duration: time.Second,
		Start: func(ctx context.Context, exe string, args ...string) error {
			gotArgs = append([]string{exe}, args...)
			d := filepath.Join(filepath.Dir(cfg), "work", "crashes", "4f1a2b")
			if err := os.MkdirAll(d, 0o700); err != nil {
				return err
			}
			os.WriteFile(filepath.Join(d, "description"), []byte("KASAN: slab-out-of-bounds Write in ext4_fill_record\n"), 0o600)
			os.WriteFile(filepath.Join(d, "report0"), report, 0o600)
			<-ctx.Done()
			return ctx.Err()
		}}
	cs, err := RunKernel(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(gotArgs, " ") != "/usr/local/bin/syz-manager -config "+cfg {
		t.Errorf("command: %v", gotArgs)
	}
	if len(cs) != 1 || cs[0].Title != "KASAN: slab-out-of-bounds Write in ext4_fill_record" {
		t.Fatalf("crashes: %+v", cs)
	}
	in := KernelInputs(t.TempDir(), cs)
	if len(in) != 1 || in[0].Label != core.LabelLead || in[0].Location.File != "fs/ext4/record.c" || in[0].Location.StartLine != 211 || in[0].Severity != core.SevHigh {
		t.Fatalf("inputs: %+v", in)
	}
}

func TestKernel_ImportReports(t *testing.T) {
	dir := t.TempDir()
	report, _ := os.ReadFile(filepath.Join("..", "binary", "crash", "testdata", "kasan-slab.txt"))
	os.WriteFile(filepath.Join(dir, "kasan.txt"), report, 0o600)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("nothing here"), 0o600)
	os.WriteFile(filepath.Join(dir, "asan.txt"), []byte("==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n"), 0o600)
	cs, err := ParseKernelReports([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].Report.Kind != "slab-out-of-bounds" {
		t.Fatalf("kernel reports: %+v", cs)
	}
}

// TestKernel_RealSyzkaller only checks that a real lab set-up passes the
// checks; starting virtual machines is left to the person.
func TestKernel_RealSyzkaller(t *testing.T) {
	cfg := os.Getenv("KESTIRO_SYZ_CONFIG")
	if cfg == "" {
		t.Skip("set KESTIRO_SYZ_CONFIG to a lab syzkaller configuration to check it")
	}
	if _, _, err := CheckKernel(context.Background(), KernelSpec{Config: cfg, Environment: "lab", Env: toolchain.SystemEnv()}); err != nil {
		t.Fatal(err)
	}
}
