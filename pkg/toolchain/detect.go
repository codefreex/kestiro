// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package toolchain

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Status is what detection found for one tool.
type Status struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Purpose     Purpose `json:"purpose"`
	Licence     string  `json:"licence"`
	Found       bool    `json:"found"`
	Version     string  `json:"version,omitempty"`
	Path        string  `json:"path,omitempty"`
	RunsAs      string  `json:"runs_as"`
	Uses        string  `json:"uses"`
	MinVersion  string  `json:"min_version,omitempty"`
	TooOld      bool    `json:"too_old,omitempty"`
	Copyleft    bool    `json:"user_installed_only,omitempty"`
	InstallHint string  `json:"install_hint,omitempty"`
	Note        string  `json:"note,omitempty"`
	// Home is the install folder, for tools found through one (Ghidra).
	Home string `json:"-"`
}

// Usable reports whether the tool was found and is new enough.
func (s Status) Usable() bool { return s.Found && !s.TooOld }

// Env is everything detection touches, so tests can replace it.
type Env struct {
	LookPath func(string) (string, error)
	Getenv   func(string) string
	Stat     func(string) (os.FileInfo, error)
	ReadFile func(string) ([]byte, error)
	// Run starts a program and returns its combined output. A non-zero exit
	// is still returned with the output (many tools print their version
	// and exit 1).
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	GOOS string
	// Config holds paths saved with kestiro tools setup.
	Config *Config
}

// SystemEnv is the real machine.
func SystemEnv() Env {
	cfg, _ := LoadConfig("")
	return Env{LookPath: exec.LookPath, Getenv: os.Getenv, Stat: os.Stat, ReadFile: os.ReadFile, Run: runProbe, GOOS: runtime.GOOS, Config: cfg}
}

func (e Env) fill() Env {
	if e.LookPath == nil {
		e.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	}
	if e.Getenv == nil {
		e.Getenv = func(string) string { return "" }
	}
	if e.Stat == nil {
		e.Stat = os.Stat
	}
	if e.ReadFile == nil {
		e.ReadFile = os.ReadFile
	}
	if e.Run == nil {
		e.Run = func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("cannot run programs")
		}
	}
	if e.GOOS == "" {
		e.GOOS = runtime.GOOS
	}
	return e
}

// probeTimeout bounds every version probe.
const probeTimeout = 8 * time.Second

func runProbe(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Env = ScrubbedEnv(nil)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if len(out) > 64<<10 {
		out = out[:64<<10]
	}
	return out, err
}

// Detect checks every tool in tools (Registry() when nil), in parallel.
func Detect(ctx context.Context, env Env, tools []Tool) []Status {
	if tools == nil {
		tools = Registry()
	}
	env = env.fill()
	out := make([]Status, len(tools))
	var wg sync.WaitGroup
	for i, t := range tools {
		wg.Add(1)
		go func(i int, t Tool) {
			defer wg.Done()
			out[i] = detectOne(ctx, env, t)
		}(i, t)
	}
	wg.Wait()
	return out
}

// Find detects one tool by id.
func Find(ctx context.Context, env Env, id string) (Status, error) {
	t, ok := Lookup(id)
	if !ok {
		return Status{}, fmt.Errorf("unknown tool %q (known: %s)", id, strings.Join(IDs(), ", "))
	}
	return detectOne(ctx, env.fill(), t), nil
}

// MissingError says a tool is not installed and how to install it.
type MissingError struct {
	Status Status
}

func (e *MissingError) Error() string {
	s := e.Status
	if s.Found && s.TooOld {
		return fmt.Sprintf("%s %s is installed, but Kestiro needs %s or newer. %s", s.Name, s.Version, s.MinVersion, s.InstallHint)
	}
	return fmt.Sprintf("%s is not installed. %s", s.Name, s.InstallHint)
}

// Require returns the tool's status, or a MissingError when it cannot be used.
func Require(ctx context.Context, env Env, id string) (Status, error) {
	st, err := Find(ctx, env, id)
	if err != nil {
		return st, err
	}
	if !st.Usable() {
		return st, &MissingError{Status: st}
	}
	return st, nil
}

func detectOne(ctx context.Context, env Env, t Tool) Status {
	st := Status{ID: t.ID, Name: t.Name, Purpose: t.Purpose, Licence: t.Licence, RunsAs: RunsAs, Uses: t.Uses,
		MinVersion: t.MinVersion, Copyleft: t.Copyleft}
	hint := t.Install[env.GOOS]
	if hint == "" {
		hint = t.Install["any"]
	}
	st.InstallHint = hint

	path, home := locate(env, t)
	if path == "" {
		if t.Copyleft {
			st.Note = "Kestiro never ships this tool; it runs it only when you have installed it yourself."
		}
		return st
	}
	st.Path = path
	st.Home = home
	if t.PythonModule != "" {
		out, err := env.Run(ctx, path, "-c", "import "+t.PythonModule+",sys;sys.stdout.write("+t.PythonModule+".__version__)")
		v := strings.TrimSpace(string(out))
		if err != nil || !versionLike(v) {
			st.Path = ""
			st.Note = fmt.Sprintf("Python was found, but it cannot import %s.", t.PythonModule)
			return st
		}
		st.Found, st.Version = true, v
	} else {
		st.Found = true
		st.Version = probeVersion(ctx, env, t, path, home)
	}
	if st.Version != "" && t.MinVersion != "" && CompareVersions(st.Version, t.MinVersion) < 0 {
		st.TooOld = true
		st.Note = fmt.Sprintf("Version %s is older than %s, the oldest Kestiro works with.", st.Version, t.MinVersion)
	}
	if st.Version == "" && st.Note == "" {
		st.Note = "Found, but its version could not be read."
	}
	return st
}

// locate finds the executable: a saved path first, then the install folder
// variable, then PATH. It returns the executable and, when known, the
// install folder.
func locate(env Env, t Tool) (path, home string) {
	isFile := func(p string) bool {
		fi, err := env.Stat(p)
		return err == nil && !fi.IsDir()
	}
	isDir := func(p string) bool {
		fi, err := env.Stat(p)
		return err == nil && fi.IsDir()
	}
	underHome := func(h string) string {
		for _, rel := range t.HomeRel {
			if p := filepath.Join(h, filepath.FromSlash(rel)); isFile(p) && suitsOS(env.GOOS, p) {
				return p
			}
		}
		return ""
	}
	if env.Config != nil {
		if saved := env.Config.Paths[t.ID]; saved != "" {
			switch {
			case isDir(saved) && len(t.HomeRel) > 0:
				if p := underHome(saved); p != "" {
					return p, saved
				}
			case isFile(saved):
				return saved, homeFromExe(t, saved)
			}
		}
	}
	if t.HomeEnv != "" {
		if h := strings.TrimSpace(env.Getenv(t.HomeEnv)); h != "" && isDir(h) {
			if p := underHome(h); p != "" {
				return p, h
			}
		}
	}
	for _, c := range t.Commands {
		if p, err := env.LookPath(c); err == nil && p != "" {
			return p, homeFromExe(t, p)
		}
	}
	return "", ""
}

// suitsOS keeps the .bat launcher on Windows and the shell launcher elsewhere.
func suitsOS(goos, p string) bool {
	bat := strings.EqualFold(filepath.Ext(p), ".bat")
	if goos == "windows" {
		return bat || filepath.Ext(p) == ".exe"
	}
	return !bat
}

// homeFromExe derives the install folder for tools whose executable sits
// in a known place under it (Ghidra: <home>/support/analyzeHeadless).
func homeFromExe(t Tool, exe string) string {
	if t.VersionFile == "" {
		return ""
	}
	dir := filepath.Dir(exe)
	if strings.EqualFold(filepath.Base(dir), "support") {
		return filepath.Dir(dir)
	}
	return ""
}

func probeVersion(ctx context.Context, env Env, t Tool, path, home string) string {
	if t.VersionFile != "" {
		if home == "" {
			return ""
		}
		b, err := env.ReadFile(filepath.Join(home, filepath.FromSlash(t.VersionFile)))
		if err != nil || t.VersionRe == nil {
			return ""
		}
		if m := t.VersionRe.FindSubmatch(b); m != nil {
			return string(m[1])
		}
		return ""
	}
	if len(t.VersionArgs) == 0 || t.VersionRe == nil {
		return ""
	}
	out, _ := env.Run(ctx, path, t.VersionArgs...)
	if m := t.VersionRe.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

func versionLike(v string) bool {
	return v != "" && len(v) < 40 && v[0] >= '0' && v[0] <= '9'
}

// CompareVersions compares dotted versions numerically ("10.3" < "11.2.1").
// Letters after a number (4.21c) are ignored.
func CompareVersions(a, b string) int {
	pa, pb := splitVersion(a), splitVersion(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitVersion(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	var out []int
	for _, part := range strings.Split(v, ".") {
		n := 0
		digits := 0
		for _, r := range part {
			if r < '0' || r > '9' {
				break
			}
			n = n*10 + int(r-'0')
			digits++
		}
		if digits == 0 {
			break
		}
		out = append(out, n)
	}
	return out
}

// ScrubbedEnv returns a minimal environment for an external tool: the
// variables a program needs to start (PATH, home and temp folders, locale,
// Java and tool install folders) and nothing else, so tokens and keys in
// the person's environment never reach a third-party program. extra is
// appended as NAME=value pairs.
func ScrubbedEnv(extra map[string]string) []string {
	keep := []string{"PATH", "HOME", "USER", "LOGNAME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
		"TEMP", "TMP", "TMPDIR", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "PROGRAMFILES", "PROGRAMDATA",
		"LANG", "LC_ALL", "LC_CTYPE", "TERM", "JAVA_HOME", "GHIDRA_INSTALL_DIR", "VIRTUAL_ENV", "PYTHONHOME", "GOPATH", "GOROOT",
		"GOCACHE", "GOMODCACHE", "GOFLAGS", "GOPROXY", "GONOSUMDB", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"}
	var out []string
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}

// itoa is strconv.Itoa, kept short for messages.
func itoa(n int) string { return strconv.Itoa(n) }
