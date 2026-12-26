// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package sandbox runs commands in isolation for verification, fixes and
// proofs (ENT-010, 05 §2, 09 T1/T2).
//
// Backends, strongest first:
//
//   - firecracker: a Firecracker microVM started through the jailer (Linux
//     with /dev/kvm only). No network device; optional egress through an
//     allowlist proxy reached over vsock.
//   - gvisor: Docker with the runsc runtime (user-space kernel).
//   - docker: a hardened Docker container (no network, read-only root,
//     all capabilities dropped, no-new-privileges, pids/memory/CPU limits,
//     non-root user).
//   - basic: a local process on a scrubbed environment and a temporary copy
//     of the project, with a timeout and process-tree kill. It provides no
//     isolation and is refused for anything except trusted test commands.
//
// Select picks the strongest available backend and refuses untrusted jobs
// (verify, fix, exploit) when only the basic runner is available.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Level is the isolation strength of a backend. Higher is stronger.
type Level int

const (
	// LevelNone is a plain local process (basic runner).
	LevelNone Level = iota
	// LevelContainer is a hardened Linux container sharing the host kernel.
	LevelContainer
	// LevelUserKernel is a container behind a user-space kernel (gVisor).
	LevelUserKernel
	// LevelMicroVM is a hardware-virtualised microVM (Firecracker).
	LevelMicroVM
)

// String returns a short, user-facing description of the level.
func (l Level) String() string {
	switch l {
	case LevelNone:
		return "none (local process)"
	case LevelContainer:
		return "container"
	case LevelUserKernel:
		return "container with a separate kernel"
	case LevelMicroVM:
		return "virtual machine"
	}
	return fmt.Sprintf("level %d", int(l))
}

// Purpose says why a command runs. It decides the minimum isolation.
type Purpose string

const (
	// PurposeTrustedTest is the project's own build or test command run by
	// the user on their own machine. The only purpose the basic runner accepts.
	PurposeTrustedTest Purpose = "trusted_test"
	// PurposeVerify reproduces a finding (DET-020).
	PurposeVerify Purpose = "verify"
	// PurposeFix builds and tests a fix candidate (FIX-003, FIX-004).
	PurposeFix Purpose = "fix"
	// PurposeExploit runs a proof-of-concept exploit.
	PurposeExploit Purpose = "exploit"
)

// MinLevel is the weakest isolation a purpose may run under.
func (p Purpose) MinLevel() Level {
	switch p {
	case PurposeTrustedTest:
		return LevelNone
	default:
		// Unknown purposes are treated as untrusted.
		return LevelContainer
	}
}

// Untrusted reports whether the purpose runs code Kestiro does not trust.
func (p Purpose) Untrusted() bool { return p.MinLevel() > LevelNone }

func (p Purpose) describe() string {
	switch p {
	case PurposeTrustedTest:
		return "running your test command"
	case PurposeVerify:
		return "checking a finding"
	case PurposeFix:
		return "testing a fix"
	case PurposeExploit:
		return "running a proof of concept"
	}
	return "running untrusted code"
}

// MountMode says how the project folder is given to the sandbox.
type MountMode string

const (
	// MountReadOnly exposes the folder read-only.
	MountReadOnly MountMode = "ro"
	// MountCopy exposes a throw-away writable copy; the original is never touched.
	MountCopy MountMode = "copy"
)

// NetworkMode controls outbound network access.
type NetworkMode string

const (
	// NetworkNone gives no network at all (the default).
	NetworkNone NetworkMode = "none"
	// NetworkEgressAllowlist allows outbound connections only to the hosts in
	// Spec.Egress, through a filtering proxy outside the sandbox.
	NetworkEgressAllowlist NetworkMode = "egress-allowlist"
)

// Mount is the project folder given to the sandbox.
type Mount struct {
	// HostPath is the folder on the host. Empty means no folder.
	HostPath string
	// Mode is MountReadOnly or MountCopy (default MountCopy).
	Mode MountMode
}

// Defaults applied by Normalize.
const (
	DefaultTimeout     = 10 * time.Minute
	DefaultMemoryBytes = 1 << 30 // 1 GiB
	DefaultCPUs        = 1.0
	DefaultPids        = 256
	DefaultOutputLimit = 1 << 20 // 1 MiB per stream
	DefaultTmpfsBytes  = 256 << 20
	// GuestWorkDir is where the project appears inside isolated backends.
	GuestWorkDir = "/work"
)

// Spec describes one sandboxed run.
type Spec struct {
	// Purpose decides the minimum isolation. Required.
	Purpose Purpose
	// Image is the container image (docker, gvisor). Exploit runs require a
	// digest-pinned image ("name@sha256:...").
	Image string
	// Cmd is the program and its arguments. Required.
	Cmd []string
	// WorkDir is the project folder.
	WorkDir Mount
	// Env holds variables set explicitly inside the sandbox. Nothing from the
	// host environment is passed unless named in PassEnv.
	Env map[string]string
	// PassEnv names host variables copied in if set (allowlist).
	PassEnv []string
	// Network is NetworkNone (default) or NetworkEgressAllowlist.
	Network NetworkMode
	// Egress lists allowed destinations for NetworkEgressAllowlist, as
	// "host", "host:port" or "*.domain[:port]".
	Egress []string
	// CPUs is the CPU limit (fractional allowed).
	CPUs float64
	// MemoryBytes is the memory limit.
	MemoryBytes int64
	// Pids is the maximum number of processes/threads.
	Pids int
	// Timeout is the wall-clock limit.
	Timeout time.Duration
	// OutputLimit caps captured bytes per stream (stdout, stderr).
	OutputLimit int
	// Stdin is optional input.
	Stdin []byte
	// Prepared runs the command on top of an earlier Prepare: the project's
	// packages are installed and the network is off. Image is not needed then.
	Prepared *Prepared
	// Ref names the work this run belongs to. Container runners put it on
	// the container as the label io.kestiro.ref, so a hosted worker can find
	// its own containers from outside. The program inside never sees it.
	Ref string
}

// Result is the outcome of a run. It records the backend and its isolation
// level so evidence bundles can state where a proof ran (GAP-056).
type Result struct {
	ID         string        `json:"id"`
	Runner     string        `json:"runner"`
	Isolation  Level         `json:"isolation"`
	Image      string        `json:"image,omitempty"`
	ExitCode   int           `json:"exit_code"`
	Stdout     []byte        `json:"stdout"`
	Stderr     []byte        `json:"stderr"`
	Truncated  bool          `json:"truncated"`
	TimedOut   bool          `json:"timed_out"`
	OOMKilled  bool          `json:"oom_killed"`
	LimitHit   string        `json:"limit_hit,omitempty"` // "time", "memory", "pids", "disk"
	Started    time.Time     `json:"started"`
	Duration   time.Duration `json:"duration"`
	Network    NetworkMode   `json:"network"`
	EgressSeen []string      `json:"egress_seen,omitempty"` // destinations the proxy allowed or blocked
	// Packages says how the packages this run used were installed, when they
	// were fetched in a step of their own before the network was turned off.
	Packages *PackagesInfo `json:"packages,omitempty"`
}

// Runner is one sandbox backend.
type Runner interface {
	// Name is the backend id: "firecracker", "gvisor", "docker" or "basic".
	Name() string
	// Isolation is the strength of the backend.
	Isolation() Level
	// Available returns nil when the backend can run on this host, or a
	// user-facing reason why not.
	Available(ctx context.Context) error
	// Run executes spec. A non-zero exit of the command is not an error; an
	// error means the sandbox itself failed or refused the run.
	Run(ctx context.Context, spec Spec) (Result, error)
}

// ErrUnavailable wraps every "backend cannot run here" error.
var ErrUnavailable = errors.New("isolation is not available")

// unavailable builds an ErrUnavailable with a user-facing reason.
func unavailable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnavailable, fmt.Sprintf(format, a...))
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// credentialWords matches variable names that usually hold credentials.
// Tokens and keys never enter the sandbox (09 T3).
var credentialWords = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|SESSION|COOKIE)`)

// credentialName reports whether a variable name looks like it holds a
// credential. "AUTH" counts as a word (DOCKER_AUTH_CONFIG, NPM_CONFIG__AUTH,
// GITHUB_OAUTH, AUTHORIZATION, AUTHTOKEN) but not inside AUTHOR, so
// GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL, which tests often need, pass.
func credentialName(name string) bool {
	if credentialWords.MatchString(name) {
		return true
	}
	for _, part := range strings.Split(strings.ToUpper(name), "_") {
		if part == "AUTHOR" || part == "AUTHORS" {
			continue
		}
		if strings.HasPrefix(part, "AUTH") || strings.HasSuffix(part, "AUTH") {
			return true
		}
	}
	return false
}

// Normalize fills defaults and validates the spec. It never mutates the
// caller's maps or slices.
func Normalize(s Spec) (Spec, error) {
	if s.Purpose == "" {
		return s, core.Usage("sandbox: say why the command runs (purpose is missing)")
	}
	switch s.Purpose {
	case PurposeTrustedTest, PurposeVerify, PurposeFix, PurposeExploit:
	default:
		return s, core.Usage("sandbox: unknown purpose %q", s.Purpose)
	}
	if len(s.Cmd) == 0 || strings.TrimSpace(s.Cmd[0]) == "" {
		return s, core.Usage("sandbox: no command to run")
	}
	s.Cmd = append([]string(nil), s.Cmd...)
	if s.WorkDir.HostPath != "" && s.WorkDir.Mode == "" {
		s.WorkDir.Mode = MountCopy
	}
	switch s.WorkDir.Mode {
	case "", MountReadOnly, MountCopy:
	default:
		return s, core.Usage("sandbox: unknown folder mode %q (use ro or copy)", s.WorkDir.Mode)
	}
	if s.Network == "" {
		s.Network = NetworkNone
	}
	switch s.Network {
	case NetworkNone:
		if len(s.Egress) > 0 {
			return s, core.Usage("sandbox: network is off but allowed destinations were given")
		}
	case NetworkEgressAllowlist:
		if len(s.Egress) == 0 {
			return s, core.Usage("sandbox: network access list is empty; use no network instead")
		}
		for _, e := range s.Egress {
			if _, err := parseEgressRule(e); err != nil {
				return s, core.Usage("sandbox: %v", err)
			}
		}
	default:
		return s, core.Usage("sandbox: unknown network mode %q (use none or egress-allowlist)", s.Network)
	}
	if s.Prepared != nil && s.Network != NetworkNone {
		return s, core.Usage("sandbox: packages are already installed, so the command runs with the network off")
	}
	if s.Purpose == PurposeExploit && s.Network != NetworkNone {
		return s, core.Refused("a proof of concept always runs with the network off")
	}
	if s.CPUs < 0 || s.MemoryBytes < 0 || s.Pids < 0 || s.Timeout < 0 || s.OutputLimit < 0 {
		return s, core.Usage("sandbox: limits cannot be negative")
	}
	if s.CPUs == 0 {
		s.CPUs = DefaultCPUs
	}
	if s.MemoryBytes == 0 {
		s.MemoryBytes = DefaultMemoryBytes
	}
	if s.MemoryBytes < 6<<20 {
		return s, core.Usage("the memory limit must be at least 6 MiB")
	}
	if s.Pids == 0 {
		s.Pids = DefaultPids
	}
	if s.Timeout == 0 {
		s.Timeout = DefaultTimeout
	}
	if s.OutputLimit == 0 {
		s.OutputLimit = DefaultOutputLimit
	}
	env := make(map[string]string, len(s.Env))
	for k, v := range s.Env {
		if !envNameRe.MatchString(k) {
			return s, core.Usage("sandbox: invalid variable name %q", k)
		}
		if err := checkEnvSafe(k, v); err != nil {
			return s, err
		}
		env[k] = v
	}
	s.Env = env
	pass := make([]string, 0, len(s.PassEnv))
	for _, k := range s.PassEnv {
		if !envNameRe.MatchString(k) {
			return s, core.Usage("sandbox: invalid variable name %q", k)
		}
		if credentialName(k) {
			return s, core.Refused("the isolated run does not pass %s: it looks like a credential, and credentials never enter it", k)
		}
		pass = append(pass, k)
	}
	s.PassEnv = pass
	if s.Image != "" && !imageRefRe.MatchString(s.Image) {
		// The image is placed on the docker command line; a value such as
		// "--privileged" would otherwise be read as an option.
		return s, core.Usage("%q is not a container image name", s.Image)
	}
	if s.Purpose == PurposeExploit && s.Image != "" && !pinnedImageRe.MatchString(s.Image) {
		return s, core.Refused("a proof of concept must use an image pinned by digest (name@sha256:...)")
	}
	return s, nil
}

// ValidImage reports whether name is a container image name.
func ValidImage(name string) bool { return imageRefRe.MatchString(name) }

// imageRefRe is a container image reference: [registry[:port]/]name[:tag][@digest].
// It must start with a letter or digit, so it can never be taken for an option.
var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(/[A-Za-z0-9._/-]{1,255}(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?)?(@sha256:[a-f0-9]{64})?$`)

// pinnedImageRe is an image pinned by a full SHA-256 digest.
var pinnedImageRe = regexp.MustCompile(`@sha256:[a-f0-9]{64}$`)

func checkEnvSafe(k, v string) error {
	if credentialName(k) {
		return core.Refused("the isolated run does not accept %s: it looks like a credential, and credentials never enter it", k)
	}
	if redact.Contains(v) {
		return core.Refused("the isolated run does not accept %s: its value looks like a secret, and secrets never enter it", k)
	}
	return nil
}

// resolveEnv returns the final NAME=value list: explicit Env plus PassEnv
// values read through lookup. Sorted for reproducible runs.
func resolveEnv(s Spec, lookup func(string) (string, bool)) ([]string, error) {
	out := map[string]string{}
	for _, k := range s.PassEnv {
		if v, ok := lookup(k); ok {
			if redact.Contains(v) {
				return nil, core.Refused("the isolated run does not pass %s: its value looks like a secret, and secrets never enter it", k)
			}
			out[k] = v
		}
	}
	for k, v := range s.Env {
		out[k] = v
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	list := make([]string, 0, len(keys))
	for _, k := range keys {
		list = append(list, k+"="+out[k])
	}
	return list, nil
}

// guestPath joins a path inside a Linux guest.
func guestPath(elem ...string) string { return path.Join(elem...) }

// cappedBuffer keeps the first n bytes written and silently discards the
// rest, so a chatty process is never blocked on a full pipe.
type cappedBuffer struct {
	mu        sync.Mutex
	n         int
	buf       []byte
	truncated bool
}

func newCappedBuffer(n int) *cappedBuffer { return &cappedBuffer{n: n} }

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	room := c.n - len(c.buf)
	if room <= 0 {
		if len(p) > 0 {
			c.truncated = true
		}
		return len(p), nil
	}
	if len(p) > room {
		c.buf = append(c.buf, p[:room]...)
		c.truncated = true
		return len(p), nil
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf
}
