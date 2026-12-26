// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

func argValue(args []string, flag string) []string {
	var vals []string
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag {
			vals = append(vals, args[i+1])
		}
	}
	return vals
}

func hasArg(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

// TestREQ_ENT010_DockerHardeningFlags proves every container run carries
// the isolation flags.
func TestREQ_ENT010_DockerHardeningFlags(t *testing.T) {
	spec, err := Normalize(Spec{Purpose: PurposeVerify, Image: "busybox", Cmd: []string{"sh", "-c", "id"},
		Pids: 64, MemoryBytes: 128 << 20, CPUs: 0.5, Env: map[string]string{"MODE": "test"}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		plan    dockerPlan
		want    map[string]string // flag -> one expected value ("" = present)
		absent  []string
		tailCmd []string
	}{
		{
			name: "docker",
			plan: dockerPlan{name: "kestiro-x", user: nobodyUser, workMount: "/src", workRO: true, env: []string{"MODE=test"}},
			want: map[string]string{
				"--network": "none", "--read-only": "", "--cap-drop": "ALL", "--security-opt": "no-new-privileges",
				"--pids-limit": "64", "--memory": "134217728", "--memory-swap": "134217728", "--cpus": "0.5",
				"--user": "65534:65534", "--mount": "type=bind,source=/src,target=/work,readonly", "--ipc": "private", "--entrypoint": "",
				"--env": "MODE=test", "--log-driver": "none",
			},
			absent:  []string{"--runtime", "--privileged", "--net=host", "nproc=64:64"},
			tailCmd: []string{"busybox", "sh", "-c", "id"},
		},
		{
			name: "gvisor",
			plan: dockerPlan{name: "kestiro-y", user: "1000:1000", runtime: "runsc"},
			want: map[string]string{"--runtime": "runsc", "--network": "none", "--user": "1000:1000", "--ulimit": "nproc=64:64", "--pids-limit": "228",
				"--tmpfs": "/work:rw,nosuid,nodev,size=67108864"},
			tailCmd: []string{"busybox", "sh", "-c", "id"},
		},
		{
			// Even with a network access list the container has no network: the
			// helper talks to Kestiro over its standard input and output.
			name: "network access list through the tunnel",
			plan: dockerPlan{name: "kestiro-z", user: nobodyUser, netHelper: "/opt/kestiro-net"},
			want: map[string]string{"--network": "none", "--read-only": "", "--cap-drop": "ALL", "--entrypoint": guestHelperPath,
				"--mount": "type=bind,source=/opt/kestiro-net,target=" + guestHelperPath + ",readonly"},
			absent:  []string{"--privileged", "--publish", "--add-host", "id"},
			tailCmd: []string{"busybox", "--container", "--port", "3128"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := tc.plan.runArgs(spec)
			if args[0] != "run" {
				t.Fatalf("not a run command: %v", args)
			}
			for flag, val := range tc.want {
				vals := argValue(args, flag)
				if !hasArg(args, flag) {
					t.Fatalf("missing %s in %v", flag, args)
				}
				if val == "" && flag == "--read-only" {
					continue
				}
				found := false
				for _, v := range vals {
					if v == val {
						found = true
					}
				}
				if !found {
					t.Fatalf("%s values %v lack %q", flag, vals, val)
				}
			}
			for _, a := range tc.absent {
				if hasArg(args, a) {
					t.Fatalf("unexpected %s in %v", a, args)
				}
			}
			tail := args[len(args)-len(tc.tailCmd):]
			if strings.Join(tail, " ") != strings.Join(tc.tailCmd, " ") {
				t.Fatalf("command tail %v, want %v", tail, tc.tailCmd)
			}
			for _, tm := range argValue(args, "--tmpfs") {
				if strings.HasPrefix(tm, "/tmp:") && !strings.Contains(tm, "noexec") {
					t.Fatalf("/tmp must be noexec: %s", tm)
				}
			}
		})
	}
}

func fakeDockerRunner(t *testing.T, mode string, rt string) (*Docker, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "docker.log")
	cfg := DockerConfig{
		Binary:       testBinary(),
		CLIEnv:       []string{"KST_FAKE_DOCKER=1", "KST_FAKE_DOCKER_MODE=" + mode, "KST_FAKE_DOCKER_LOG=" + logPath},
		ProbeTimeout: 20 * time.Second,
		Prefix:       "kestiro-",
	}
	if rt == "runsc" {
		return NewGVisor(cfg), logPath
	}
	return NewDocker(cfg), logPath
}

func readCalls(t *testing.T, logPath string) [][]string {
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		line = strings.TrimRight(line, "\r")
		calls = append(calls, strings.Split(line, "\x1f"))
	}
	return calls
}

func TestDockerAvailability(t *testing.T) {
	tests := []struct {
		name, mode, rt string
		ok             bool
		reason         string
	}{
		{"engine running", "ok", "", true, ""},
		{"engine down", "down", "", false, "not running"},
		{"windows containers", "windows", "", false, "Linux containers"},
		{"gvisor missing", "ok", "runsc", false, "gVisor"},
		{"gvisor present", "runsc", "runsc", true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := fakeDockerRunner(t, tc.mode, tc.rt)
			err := d.Available(context.Background())
			if tc.ok != (err == nil) {
				t.Fatalf("available=%v err=%v", err == nil, err)
			}
			if err != nil && !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("reason %q lacks %q", err, tc.reason)
			}
		})
	}
	d := NewDocker(DockerConfig{Binary: "kestiro-no-such-docker"})
	if err := d.Available(context.Background()); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("missing binary: %v", err)
	}
}

func TestDockerRunFlowWithFakeCLI(t *testing.T) {
	proj := t.TempDir()
	os.WriteFile(filepath.Join(proj, "a.txt"), []byte("a"), 0o600)
	tests := []struct {
		name     string
		mode     string
		wantExit int
		wantOOM  bool
	}{
		{"success", "ok", 0, false},
		{"command exit code", "exit3", 3, false},
		{"out of memory", "oom", 137, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, logPath := fakeDockerRunner(t, tc.mode, "")
			res, err := d.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: "busybox", Cmd: []string{"true"},
				WorkDir: Mount{HostPath: proj, Mode: MountCopy}, Timeout: 20 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if res.ExitCode != tc.wantExit || res.OOMKilled != tc.wantOOM {
				t.Fatalf("exit=%d oom=%v, want %d %v", res.ExitCode, res.OOMKilled, tc.wantExit, tc.wantOOM)
			}
			if tc.wantOOM && res.LimitHit != "memory" {
				t.Fatalf("limit not recorded: %q", res.LimitHit)
			}
			if !strings.Contains(string(res.Stdout), "hello from container") {
				t.Fatalf("output not captured: %q", res.Stdout)
			}
			if res.Runner != "docker" || res.Isolation != LevelContainer || res.Image != "busybox@"+fakeDigest {
				t.Fatalf("backend not recorded: %+v", res)
			}
			calls := readCalls(t, logPath)
			var verbs []string
			var run []string
			for _, c := range calls {
				verbs = append(verbs, c[0])
				if c[0] == "run" {
					run = c
				}
			}
			joined := strings.Join(verbs, ",")
			if !strings.Contains(joined, "run,inspect,rm") {
				t.Fatalf("unexpected call sequence %s", joined)
			}
			vol := argValue(run, "--mount")
			if len(vol) != 1 || strings.Contains(vol[0], "source="+proj+",") || strings.HasSuffix(vol[0], ",readonly") {
				t.Fatalf("copy mode must mount a writable throw-away copy, got %v", vol)
			}
		})
	}
}

func TestDockerRefusesWithoutImageOrNamedHelper(t *testing.T) {
	d, logPath := fakeDockerRunner(t, "ok", "")
	_, err := d.Run(context.Background(), Spec{Purpose: PurposeVerify, Cmd: []string{"true"}})
	if core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("missing image: %v", err)
	}
	// A helper the user named must exist; Kestiro does not quietly use another.
	d.cfg.NetHelper = filepath.Join(t.TempDir(), "missing-kestiro-net")
	_, err = d.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: "busybox", Cmd: []string{"true"},
		Network: NetworkEgressAllowlist, Egress: []string{"example.com"}})
	if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing helper must be refused clearly: %v", err)
	}
	for _, c := range readCalls(t, logPath) {
		if c[0] == "run" {
			t.Fatalf("a container was started: %v", c)
		}
	}
}

// TestREQ_ENT010_NetworkListWorksOnEveryComputer: a network access list used
// to need Linux and a helper nobody had set up. Now the helper is built in,
// the container still has no network, and the list decides in the Kestiro
// process. The fake docker CLI runs the real container side of the tunnel.
func TestREQ_ENT010_NetworkListWorksOnEveryComputer(t *testing.T) {
	d, logPath := fakeDockerRunner(t, "ok", "")
	res, err := d.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: "busybox", Cmd: []string{"fetch", "blocked.test:443"},
		Network: NetworkEgressAllowlist, Egress: []string{"example.test"}, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 22 || !strings.Contains(string(res.Stdout), "403") {
		t.Fatalf("the command's own result must come back: exit %d, %q, %q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if strings.Join(res.EgressSeen, ",") != "block blocked.test:443" {
		t.Fatalf("decisions not recorded: %v", res.EgressSeen)
	}
	for _, c := range readCalls(t, logPath) {
		if c[0] == "run" && argValue(c, "--network")[0] != "none" {
			t.Fatalf("the container got a network: %v", c)
		}
	}
}

// Regression: when the time limit fired before the engine had created the
// container, `docker kill` found nothing and Run waited for `docker run`
// with no limit at all. stop now retries the kill, then kills the CLI, and
// the deferred `docker rm -f` removes whatever the engine created.
func TestDockerTimeoutBeforeContainerExists(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel bool
	}{{"time limit", false}, {"cancelled", true}} {
		t.Run(tc.name, func(t *testing.T) {
			d, logPath := fakeDockerRunner(t, "slowstart", "")
			d.stopGrace = 200 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			timeout := 500 * time.Millisecond
			if tc.cancel {
				timeout = time.Minute
				time.AfterFunc(2*time.Second, cancel)
			}
			start := time.Now()
			res, err := d.Run(ctx, Spec{Purpose: PurposeVerify, Image: "busybox", Cmd: []string{"true"}, Timeout: timeout})
			if took := time.Since(start); took > 20*time.Second {
				t.Fatalf("Run took %s; the stuck docker CLI was not stopped", took)
			}
			if tc.cancel {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("want context.Canceled, got %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if !res.TimedOut || res.LimitHit != "time" || res.ExitCode == 0 {
					t.Fatalf("time limit not reported: %+v", res)
				}
			}
			var kills, rms int
			for _, c := range readCalls(t, logPath) {
				switch c[0] {
				case "kill":
					kills++
				case "rm":
					rms++
				}
			}
			if kills < 2 || rms != 1 {
				t.Fatalf("kill retried %d times, rm %d times; want retries and one rm", kills, rms)
			}
		})
	}
}

// TestDockerNotRunningIsSaidPlainly: the raw words of the docker command (a
// pipe or socket path) do not help anyone; a refused permission does.
func TestDockerNotRunningIsSaidPlainly(t *testing.T) {
	for msg, down := range map[string]bool{
		"failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check if the path is correct and if the daemon is running: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.": true,
		"failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory":                               true,
		"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?":                                                                                                                               true,
		"permission denied while trying to connect to the docker API at unix:///var/run/docker.sock":                                                                                                                                      false,
	} {
		if engineDown.MatchString(msg) != down {
			t.Errorf("not running = %v for %s", !down, msg)
		}
	}
}

// Stopping while an image downloads is a stop, not a failed download with an
// empty reason.
func TestStoppingAnImageDownloadIsAStop(t *testing.T) {
	d, _ := fakeDockerRunner(t, "slowstart", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.ensureImage(ctx, "busybox"); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}
