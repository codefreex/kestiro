// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestNormalize(t *testing.T) {
	base := Spec{Purpose: PurposeVerify, Image: "busybox", Cmd: []string{"true"}}
	tests := []struct {
		name     string
		mut      func(*Spec)
		wantCode int // 0 = ok
		wantText string
	}{
		{"defaults", func(s *Spec) {}, 0, ""},
		{"no purpose", func(s *Spec) { s.Purpose = "" }, core.ExitUsage, "purpose"},
		{"unknown purpose", func(s *Spec) { s.Purpose = "party" }, core.ExitUsage, "unknown purpose"},
		{"no command", func(s *Spec) { s.Cmd = nil }, core.ExitUsage, "no command"},
		{"bad mount mode", func(s *Spec) { s.WorkDir = Mount{HostPath: ".", Mode: "rw"} }, core.ExitUsage, "folder mode"},
		{"egress without list", func(s *Spec) { s.Network = NetworkEgressAllowlist }, core.ExitUsage, "empty"},
		{"egress list while off", func(s *Spec) { s.Egress = []string{"example.com"} }, core.ExitUsage, "network is off"},
		{"bad egress rule", func(s *Spec) { s.Network, s.Egress = NetworkEgressAllowlist, []string{"https://x.com/a"} }, core.ExitUsage, "host name"},
		{"unknown network", func(s *Spec) { s.Network = "host" }, core.ExitUsage, "unknown network"},
		{"negative limit", func(s *Spec) { s.Pids = -1 }, core.ExitUsage, "negative"},
		{"tiny memory", func(s *Spec) { s.MemoryBytes = 1024 }, core.ExitUsage, "at least"},
		{"credential env name", func(s *Spec) { s.Env = map[string]string{"GITHUB_TOKEN": "x"} }, core.ExitRefused, "credential"},
		{"secret env value", func(s *Spec) { s.Env = map[string]string{"NOTE": "AKIAIOSFODNN7EXAMPLE"} }, core.ExitRefused, "secret"},
		{"credential pass env", func(s *Spec) { s.PassEnv = []string{"AWS_SECRET_ACCESS_KEY"} }, core.ExitRefused, "credential"},
		{"bad env name", func(s *Spec) { s.Env = map[string]string{"A-B": "1"} }, core.ExitUsage, "invalid variable"},
		{"exploit with network", func(s *Spec) {
			s.Purpose, s.Network, s.Egress = PurposeExploit, NetworkEgressAllowlist, []string{"example.com"}
		}, core.ExitRefused, "network off"},
		{"exploit unpinned image", func(s *Spec) { s.Purpose = PurposeExploit }, core.ExitRefused, "pinned"},
		{"exploit pinned image", func(s *Spec) {
			s.Purpose, s.Image = PurposeExploit, "busybox@sha256:"+strings.Repeat("a", 64)
		}, 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.mut(&s)
			got, err := Normalize(s)
			if tc.wantCode == 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got.Network != NetworkNone && got.Network != NetworkEgressAllowlist {
					t.Fatalf("network not defaulted: %q", got.Network)
				}
				if got.Timeout != DefaultTimeout || got.Pids != DefaultPids || got.MemoryBytes != DefaultMemoryBytes || got.OutputLimit != DefaultOutputLimit {
					t.Fatalf("defaults not applied: %+v", got)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error containing %q", tc.wantText)
			}
			if c := core.CodeOf(err); c != tc.wantCode {
				t.Fatalf("exit code %d, want %d (%v)", c, tc.wantCode, err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("error %q does not mention %q", err, tc.wantText)
			}
		})
	}
}

func TestNormalizeDoesNotMutateCaller(t *testing.T) {
	env := map[string]string{"A": "1"}
	cmd := []string{"x", "y"}
	s, err := Normalize(Spec{Purpose: PurposeTrustedTest, Cmd: cmd, Env: env})
	if err != nil {
		t.Fatal(err)
	}
	s.Env["B"] = "2"
	s.Cmd[0] = "z"
	if len(env) != 1 || cmd[0] != "x" {
		t.Fatal("Normalize shares caller maps or slices")
	}
}

func TestResolveEnv(t *testing.T) {
	host := map[string]string{"LANG": "C", "NOTE": "ghp_" + strings.Repeat("a", 36)}
	lookup := func(k string) (string, bool) { v, ok := host[k]; return v, ok }
	tests := []struct {
		name    string
		spec    Spec
		want    string
		wantErr bool
	}{
		{"explicit wins over pass", Spec{Env: map[string]string{"LANG": "en"}, PassEnv: []string{"LANG"}}, "LANG=en", false},
		{"pass copies", Spec{PassEnv: []string{"LANG", "MISSING"}}, "LANG=C", false},
		{"secret value refused", Spec{PassEnv: []string{"NOTE"}}, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveEnv(tc.spec, lookup)
			if tc.wantErr {
				if err == nil || core.CodeOf(err) != core.ExitRefused {
					t.Fatalf("want refusal, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(got, ",") != tc.want {
				t.Fatalf("got %v want %s", got, tc.want)
			}
		})
	}
}

func TestCappedBuffer(t *testing.T) {
	tests := []struct {
		limit  int
		writes []string
		want   string
		trunc  bool
	}{
		{10, []string{"abc", "def"}, "abcdef", false},
		{4, []string{"abc", "def"}, "abcd", true},
		{3, []string{"abc", ""}, "abc", false},
		{3, []string{"abc", "d"}, "abc", true},
	}
	for _, tc := range tests {
		b := newCappedBuffer(tc.limit)
		for _, w := range tc.writes {
			if n, err := b.Write([]byte(w)); n != len(w) || err != nil {
				t.Fatalf("write must always accept input: %d %v", n, err)
			}
		}
		if string(b.Bytes()) != tc.want || b.truncated != tc.trunc {
			t.Fatalf("got %q trunc=%v, want %q trunc=%v", b.Bytes(), b.truncated, tc.want, tc.trunc)
		}
	}
}

func TestLevelStringsArePlain(t *testing.T) {
	for _, l := range []Level{LevelNone, LevelContainer, LevelUserKernel, LevelMicroVM} {
		s := strings.ToLower(l.String())
		for _, banned := range []string{"l0", "l1", "l2", "l3", "l4", "ent-", "dsse"} {
			if strings.Contains(s, banned) {
				t.Fatalf("level text %q contains internal wording %q", s, banned)
			}
		}
	}
}

// fakeRunner is a Runner with a fixed level and availability.
type fakeRunner struct {
	name  string
	level Level
	err   error
	ran   bool
}

func (f *fakeRunner) Name() string                      { return f.name }
func (f *fakeRunner) Isolation() Level                  { return f.level }
func (f *fakeRunner) Available(_ context.Context) error { return f.err }
func (f *fakeRunner) Run(_ context.Context, s Spec) (Result, error) {
	f.ran = true
	return Result{Runner: f.name}, nil
}

func runners(fc, gv, dk error) []Runner {
	return []Runner{
		&fakeRunner{name: "basic", level: LevelNone},
		&fakeRunner{name: "docker", level: LevelContainer, err: dk},
		&fakeRunner{name: "firecracker", level: LevelMicroVM, err: fc},
		&fakeRunner{name: "gvisor", level: LevelUserKernel, err: gv},
	}
}

var down = unavailable("not here")

func TestREQ_ENT010_AutoSelectPrefersStrongest(t *testing.T) {
	tests := []struct {
		name       string
		fc, gv, dk error
		purpose    Purpose
		want       string
	}{
		{"all available picks microvm", nil, nil, nil, PurposeExploit, "firecracker"},
		{"no kvm picks gvisor", down, nil, nil, PurposeVerify, "gvisor"},
		{"docker only", down, down, nil, PurposeFix, "docker"},
		{"trusted test uses strongest too", nil, nil, nil, PurposeTrustedTest, "firecracker"},
		{"trusted test falls back to basic", down, down, down, PurposeTrustedTest, "basic"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Select(context.Background(), runners(tc.fc, tc.gv, tc.dk), tc.purpose, "auto")
			if err != nil {
				t.Fatal(err)
			}
			if r.Name() != tc.want {
				t.Fatalf("picked %s, want %s", r.Name(), tc.want)
			}
		})
	}
}

func TestREQ_ENT010_RefuseUntrustedWhenOnlyBasic(t *testing.T) {
	for _, p := range []Purpose{PurposeVerify, PurposeFix, PurposeExploit} {
		t.Run(string(p), func(t *testing.T) {
			_, err := Select(context.Background(), runners(down, down, down), p, "")
			if err == nil {
				t.Fatal("untrusted job must be refused when only the basic runner is available")
			}
			if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("exit code %d, want %d", core.CodeOf(err), core.ExitRefused)
			}
			msg := err.Error()
			for _, want := range []string{"isolated container or virtual machine", "Start Docker"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("message %q lacks %q", msg, want)
				}
			}
			for _, banned := range []string{"ENT-", "L4", "DSSE"} {
				if strings.Contains(msg, banned) {
					t.Fatalf("message %q contains internal wording %q", msg, banned)
				}
			}
		})
	}
}

func TestSelectExplicitPreference(t *testing.T) {
	tests := []struct {
		name     string
		pref     string
		purpose  Purpose
		fc       error
		want     string
		wantCode int
	}{
		{"docker chosen", "docker", PurposeVerify, nil, "docker", 0},
		{"microvm unavailable", "microvm", PurposeVerify, down, "", core.ExitRefused},
		{"basic for exploit refused", "basic", PurposeExploit, nil, "", core.ExitRefused},
		{"basic for trusted test", "BASIC", PurposeTrustedTest, nil, "basic", 0},
		{"unknown", "vmware", PurposeVerify, nil, "", core.ExitUsage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Select(context.Background(), runners(tc.fc, nil, nil), tc.purpose, tc.pref)
			if tc.wantCode != 0 {
				if core.CodeOf(err) != tc.wantCode {
					t.Fatalf("got %v, want exit %d", err, tc.wantCode)
				}
				return
			}
			if err != nil || r.Name() != tc.want {
				t.Fatalf("got %v %v, want %s", r, err, tc.want)
			}
		})
	}
}

func TestProbeOrdersByIsolation(t *testing.T) {
	st := Probe(context.Background(), runners(down, nil, nil))
	if len(st) != 4 || st[0].Name != "firecracker" || st[3].Name != "basic" {
		t.Fatalf("bad order: %+v", st)
	}
	if st[0].Available || st[0].Reason != "not here" {
		t.Fatalf("reason not reported: %+v", st[0])
	}
	if !errors.Is(down, ErrUnavailable) {
		t.Fatal("unavailable must wrap ErrUnavailable")
	}
}

func TestDefaultRunnersCoverAllBackends(t *testing.T) {
	names := map[string]bool{}
	for _, r := range DefaultRunners() {
		names[r.Name()] = true
	}
	for _, n := range []string{"firecracker", "gvisor", "docker", "basic"} {
		if !names[n] {
			t.Fatalf("missing runner %s", n)
		}
	}
}

type imageRunner struct{ fakeRunner }

func (i *imageRunner) NeedsImage() bool { return true }

func TestSelectSpecSkipsContainersWithoutImage(t *testing.T) {
	rs := []Runner{
		&fakeRunner{name: "basic", level: LevelNone},
		&imageRunner{fakeRunner{name: "docker", level: LevelContainer}},
		&fakeRunner{name: "firecracker", level: LevelMicroVM, err: down},
	}
	tests := []struct {
		name    string
		spec    Spec
		want    string
		refused bool
	}{
		{"trusted test without image falls back to basic", Spec{Purpose: PurposeTrustedTest}, "basic", false},
		{"trusted test with image uses container", Spec{Purpose: PurposeTrustedTest, Image: "golang"}, "docker", false},
		{"verify without image needs the vm", Spec{Purpose: PurposeVerify}, "", true},
		{"verify with image uses container", Spec{Purpose: PurposeVerify, Image: "golang"}, "docker", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := SelectSpec(context.Background(), rs, tc.spec, "auto")
			if tc.refused {
				if core.CodeOf(err) != core.ExitRefused {
					t.Fatalf("want refusal, got %v %v", r, err)
				}
				return
			}
			if err != nil || r.Name() != tc.want {
				t.Fatalf("got %v %v, want %s", r, err, tc.want)
			}
		})
	}
}

// Regression: `--sandbox docker` for a job without an image used to say the
// Docker sandbox "is not built into this version".
func TestSelectSpecExplicitContainerWithoutImage(t *testing.T) {
	rs := []Runner{
		&fakeRunner{name: "basic", level: LevelNone},
		&imageRunner{fakeRunner{name: "docker", level: LevelContainer}},
		&imageRunner{fakeRunner{name: "gvisor", level: LevelUserKernel}},
	}
	for _, pref := range []string{"docker", "gvisor", " Docker "} {
		_, err := SelectSpec(context.Background(), rs, Spec{Purpose: PurposeTrustedTest}, pref)
		if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "needs an image") {
			t.Fatalf("%q: got %v, want a clear 'needs an image' usage error", pref, err)
		}
		if strings.Contains(err.Error(), "not built into") {
			t.Fatalf("%q: misleading message %v", pref, err)
		}
	}
	if r, err := SelectSpec(context.Background(), rs, Spec{Purpose: PurposeTrustedTest}, "basic"); err != nil || r.Name() != "basic" {
		t.Fatalf("basic without image: %v %v", r, err)
	}
}

// Regression: the credential filter matched "AUTH" anywhere, so the common
// test variables GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL were refused.
func TestCredentialNameWords(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"GIT_AUTHOR_NAME", false},
		{"GIT_AUTHOR_EMAIL", false},
		{"GIT_COMMITTER_NAME", false},
		{"CI", false},
		{"GOFLAGS", false},
		{"DOCKER_AUTH_CONFIG", true},
		{"NPM_CONFIG__AUTH", true},
		{"GITHUB_OAUTH", true},
		{"AUTHORIZATION", true},
		{"AUTHTOKEN", true},
		{"auth", true},
		{"GITHUB_TOKEN", true},
		{"AWS_SECRET_ACCESS_KEY", true},
		{"DB_PASSWORD", true},
		{"SESSION_ID", true},
	}
	for _, tc := range tests {
		if got := credentialName(tc.name); got != tc.want {
			t.Errorf("credentialName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
	if _, err := Normalize(Spec{Purpose: PurposeTrustedTest, Cmd: []string{"true"},
		Env: map[string]string{"GIT_AUTHOR_NAME": "Test"}, PassEnv: []string{"GIT_AUTHOR_EMAIL"}}); err != nil {
		t.Fatalf("git author variables refused: %v", err)
	}
}
