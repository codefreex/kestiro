// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package harden checks a host against a security baseline (DET-034) and
// applies a small, safe set of fixes with a recorded undo (FIX-018).
//
// Checks are read-only on every OS. Linux (Debian, Ubuntu and the Red Hat
// family) covers SSH, sudo and accounts, open ports, the firewall, updates,
// kernel settings, file permissions, TLS, nginx, Apache, PHP-FPM, Node and
// the common databases; Windows and macOS cover the built-in protections,
// remote access, old protocols, updates and open ports. Each item is
// described in our own words and names the matching item numbers of the CIS
// benchmarks, so people who follow one can find it there.
//
// Every change keeps an undo record: files are backed up, and other settings
// (kernel values, file permissions, services, registry values) keep the value
// they had. A change is validated and health-checked straight away and rolled
// back when the check fails. A change that could cut off a remote session is
// undone by itself unless the person confirms that they can still log in.
package harden

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Status of one check.
type Status string

const (
	StatusPass          Status = "pass"
	StatusFail          Status = "fail"
	StatusUnknown       Status = "unknown"
	StatusNotApplicable Status = "not_applicable"
)

// Label is the customer-facing status text.
func (s Status) Label() string {
	switch s {
	case StatusPass:
		return "OK"
	case StatusFail:
		return "Needs attention"
	case StatusUnknown:
		return "Could not check"
	case StatusNotApplicable:
		return "Not used here"
	}
	return string(s)
}

// Check is the result of one baseline item.
type Check struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Severity core.Severity `json:"severity"`
	Status   Status        `json:"status"`
	Current  string        `json:"current,omitempty"`
	Expected string        `json:"expected,omitempty"`
	Detail   string        `json:"detail,omitempty"`
	// Fix tells the user how to fix it by hand.
	Fix string `json:"fix,omitempty"`
	// AutoFix is true when `kestiro harden apply` can make this change.
	AutoFix bool `json:"auto_fix"`
	// Area groups the item ("Access", "Network", ...).
	Area string `json:"area,omitempty"`
	// ByName says why the change is made only when the person names the item
	// with --only: it can stop something that is in use.
	ByName string `json:"by_name,omitempty"`
	// References are the matching items of published benchmarks.
	References []Reference `json:"references,omitempty"`
	// Items are the single places that need attention (files, ports, users).
	Items []string `json:"items,omitempty"`
}

// Reference is the number of a matching item in a published benchmark.
type Reference struct {
	Benchmark string `json:"benchmark"`
	Item      string `json:"item"`
}

// Report is the outcome of `harden check`.
type Report struct {
	OS        string    `json:"os"`
	Hostname  string    `json:"hostname,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Checks    []Check   `json:"checks"`
	Passed    int       `json:"passed"`
	Failed    int       `json:"failed"`
	Unknown   int       `json:"unknown"`
	// Score is the share of decided checks that pass, 0-100.
	Score int `json:"score"`
	// Rating says in one word how urgent the open items are. The most serious
	// open item decides it: one open door is not made up for by many closed ones.
	Rating string `json:"rating"`
	// NotUsed counts items about software this machine does not have.
	NotUsed int `json:"not_used"`
	// Elevated is true when the checks ran with administrator rights.
	Elevated bool   `json:"elevated"`
	Note     string `json:"note,omitempty"`
}

func (r *Report) tally() {
	r.Passed, r.Failed, r.Unknown, r.NotUsed = 0, 0, 0, 0
	worst := core.SevInfo
	for _, c := range r.Checks {
		switch c.Status {
		case StatusPass:
			r.Passed++
		case StatusFail:
			r.Failed++
			if c.Severity.Rank() > worst.Rank() {
				worst = c.Severity
			}
		case StatusUnknown:
			r.Unknown++
		case StatusNotApplicable:
			r.NotUsed++
		}
	}
	switch {
	case r.Passed+r.Failed == 0:
		r.Rating = "Not known"
	case worst == core.SevCritical:
		r.Rating = "Act now"
	case worst == core.SevHigh:
		r.Rating = "Weak"
	case worst == core.SevMedium:
		r.Rating = "Fair"
	case r.Failed > 0:
		r.Rating = "Good"
	default:
		r.Rating = "Strong"
	}
	if d := r.Passed + r.Failed; d > 0 {
		r.Score = r.Passed * 100 / d
	} else {
		r.Score = 0
	}
}

// Find returns the check with an id.
func (r Report) Find(id string) (Check, bool) {
	for _, c := range r.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return Check{}, false
}

// FailedAtOrAbove counts failed checks at or above a severity.
func (r Report) FailedAtOrAbove(s core.Severity) int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == StatusFail && c.Severity.Rank() >= s.Rank() {
			n++
		}
	}
	return n
}

// System is everything the checks and fixes touch. OSSystem is the real
// machine; tests use a fake rooted in a temporary folder.
type System interface {
	OS() string
	Hostname() string
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm fs.FileMode) error
	Remove(path string) error
	Stat(path string) (fs.FileInfo, error)
	Glob(pattern string) ([]string, error)
	// Run executes a program and returns its standard output.
	Run(ctx context.Context, name string, args ...string) (string, error)
	LookPath(name string) (string, error)
	Getenv(key string) string
	IsRoot() bool
}

// ErrUnsupportedOS is returned for operating systems without a baseline.
var ErrUnsupportedOS = errors.New("unsupported operating system")

// CheckHost runs the read-only baseline for the system's OS. It never
// changes anything (DET-034).
func CheckHost(ctx context.Context, sys System) (Report, error) {
	r := Report{OS: sys.OS(), Hostname: sys.Hostname(), CheckedAt: time.Now().UTC(), Elevated: sys.IsRoot()}
	switch sys.OS() {
	case "windows":
		r.Checks = windowsChecks(ctx, sys)
		if !r.Elevated {
			r.Note = "Some Windows settings can only be read as administrator. Open the terminal with \"Run as administrator\" for a complete check."
		}
	case "linux":
		r.Checks = linuxChecks(ctx, sys)
		if !r.Elevated {
			r.Note = "Some settings can only be read as root. Run with sudo for a complete check."
		}
	case "darwin":
		r.Checks = darwinChecks(ctx, sys)
		if !r.Elevated {
			r.Note = "Some settings can only be read as an administrator. Run with sudo for a complete check."
		}
	default:
		return r, fmt.Errorf("%w: the host baseline covers Windows, Linux and macOS, not %s", ErrUnsupportedOS, sys.OS())
	}
	r.tally()
	return r, nil
}

// OSSystem is the real machine.
type OSSystem struct {
	// Timeout per command (default 30 s).
	Timeout time.Duration
}

func (OSSystem) OS() string { return runtime.GOOS }

func (OSSystem) Hostname() string {
	h, _ := os.Hostname()
	return h
}

func (OSSystem) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

// WriteFile replaces a file atomically (temp file and rename) keeping perm,
// its owner and its security label. A link is followed, so the file it points
// to is replaced and not the link.
func (OSSystem) WriteFile(p string, data []byte, perm fs.FileMode) error {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	dir := filepath.Dir(p)
	tmp, err := os.CreateTemp(dir, ".kestiro-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := keepOwner(p, name); err != nil {
		return fmt.Errorf("write %s: keep its owner: %w", p, err)
	}
	if err := os.Chmod(name, perm); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := os.Rename(name, p); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	return nil
}

func (OSSystem) Remove(p string) error                 { return os.Remove(p) }
func (OSSystem) Stat(p string) (fs.FileInfo, error)    { return os.Stat(p) }
func (OSSystem) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }
func (OSSystem) Readlink(p string) (string, error)     { return os.Readlink(p) }
func (OSSystem) LookPath(name string) (string, error)  { return exec.LookPath(name) }
func (OSSystem) Getenv(k string) string                { return os.Getenv(k) }
func (s OSSystem) IsRoot() bool                        { return isElevated() }
func (s OSSystem) Run(ctx context.Context, name string, args ...string) (string, error) {
	t := s.Timeout
	if t <= 0 {
		t = 30 * time.Second
	}
	if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
		t = max(t, 3*time.Minute) // a database can take a while to start
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		// The reason can stand first or last.
		if len(msg) > 400 {
			msg = strings.ToValidUTF8(msg[:200]+" ... "+msg[len(msg)-200:], "")
		}
		if msg != "" {
			return string(out), fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return string(out), fmt.Errorf("%s: %w", name, err)
	}
	return string(out), nil
}

var (
	elevatedOnce sync.Once
	elevated     bool
)

func isElevated() bool {
	elevatedOnce.Do(func() { elevated = checkElevated() })
	return elevated
}

func checkElevated() bool {
	if runtime.GOOS == "windows" {
		// "net session" succeeds only in an elevated shell.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "net", "session").Run() == nil
	}
	return os.Geteuid() == 0
}

func yesNo(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
