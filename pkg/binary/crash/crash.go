// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package crash reads crash output (AddressSanitizer, UndefinedBehavior and
// Memory sanitizers, libFuzzer, Go panics, kernel KASAN and syzbot reports,
// plain signals) and turns it into a crash report: what kind of bug, read or
// write, the call stack, a short signature that groups duplicates, and the
// weakness class and severity it suggests.
//
// The signature hashes the bug kind and the top frames of the program's own
// code, so the same bug found from two inputs groups together, and a replay
// counts as the same crash only when it stops in the same place.
package crash

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Frame is one line of a call stack.
type Frame struct {
	Function string `json:"function"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
}

func (f Frame) String() string {
	if f.File == "" {
		return f.Function
	}
	if f.Line > 0 {
		return fmt.Sprintf("%s (%s:%d)", f.Function, f.File, f.Line)
	}
	return fmt.Sprintf("%s (%s)", f.Function, f.File)
}

// Report is one parsed crash.
type Report struct {
	Kind      string        `json:"kind"`
	Detector  string        `json:"detector"` // address_sanitizer, undefined_sanitizer, memory_sanitizer, libfuzzer, go, kernel, signal
	Access    string        `json:"access,omitempty"`
	Frames    []Frame       `json:"frames"`
	Signature string        `json:"signature"`
	Severity  core.Severity `json:"severity"`
	CWE       string        `json:"cwe"`
	Title     string        `json:"title"`
	Summary   string        `json:"summary"`
}

var (
	asanErr   = regexp.MustCompile(`ERROR: AddressSanitizer: ([A-Za-z-]+)(?: on (?:unknown )?address (0x[0-9a-fA-F]+))?`)
	asanAcc   = regexp.MustCompile(`(?m)^(READ|WRITE) of size \d+`)
	asanFrame = regexp.MustCompile(`^\s*#(\d+) 0x[0-9a-fA-F]+ in (\S.*?)(?: ([^\s()]+?):(\d+)(?::\d+)?)?(?:\s+\([^()]*\+0x[0-9a-fA-F]+\))?(?:\s+\(BuildId: [^()]*\))?\s*$`)
	msanErr   = regexp.MustCompile(`WARNING: MemorySanitizer: ([a-z-]+)`)
	ubsanErr  = regexp.MustCompile(`(?m)^(\S+?):(\d+):\d+: runtime error: (.+)$`)
	lfErr     = regexp.MustCompile(`ERROR: libFuzzer: (deadly signal|timeout|out-of-memory|fuzz target exited|leak)`)
	leakErr   = regexp.MustCompile(`ERROR: LeakSanitizer: detected memory leaks`)
	goPanic   = regexp.MustCompile(`(?m)(?:^|\s)panic: (.+)$`)
	goFatal   = regexp.MustCompile(`(?m)^\s*fatal error: (.+)$`)
	goFile    = regexp.MustCompile(`^\s+(\S+\.go):(\d+)(?: \+0x[0-9a-f]+)?$`)
	kasan     = regexp.MustCompile(`BUG: KASAN: ([a-z-]+) in ([A-Za-z0-9_.]+)`)
	kasanAcc  = regexp.MustCompile(`(?m)^\s*(Read|Write) of size \d+`)
	syzTitle  = regexp.MustCompile(`(?m)^KASAN: ([a-z-]+) (Read|Write) in ([A-Za-z0-9_.]+)`)
	kNull     = regexp.MustCompile(`BUG: kernel NULL pointer dereference`)
	kGPF      = regexp.MustCompile(`general protection fault`)
	kFrame    = regexp.MustCompile(`^\s*(?:\[<[0-9a-f]+>\]\s*)?([A-Za-z_][A-Za-z0-9_.]*)\+0x[0-9a-f]+/0x[0-9a-f]+(?:\s+\[\w+\])?(?:\s+([\w./-]+\.[ch]):(\d+))?`)
	sigText   = regexp.MustCompile(`(?i)\b(segmentation fault|sigsegv|sigabrt|aborted|sigbus|bus error|sigill|illegal instruction|sigfpe|floating point exception)\b`)
)

// Parse reads crash output. ok is false when it holds no crash Kestiro
// recognises.
func Parse(output string) (r *Report, ok bool) {
	switch {
	case asanErr.MatchString(output):
		r = parseASan(output)
	case msanErr.MatchString(output):
		m := msanErr.FindStringSubmatch(output)
		r = &Report{Kind: m[1], Detector: "memory_sanitizer", Frames: sanitizerFrames(output)}
	case leakErr.MatchString(output):
		r = &Report{Kind: "memory-leak", Detector: "address_sanitizer", Frames: sanitizerFrames(output)}
	case netOverflow.MatchString(output):
		r = parseNetOverflow(output)
	case runnerErr.MatchString(output):
		r = parseRunner(output)
	case ubsanErr.MatchString(output):
		r = parseUBSan(output)
	case kasan.MatchString(output) || syzTitle.MatchString(output) || kNull.MatchString(output) || kGPF.MatchString(output):
		r = parseKernel(output)
	case goPanic.MatchString(output) || goFatal.MatchString(output):
		r = parseGo(output)
	case lfErr.MatchString(output):
		m := lfErr.FindStringSubmatch(output)
		kind := map[string]string{"deadly signal": "crash", "timeout": "timeout", "out-of-memory": "out-of-memory", "fuzz target exited": "unexpected-exit", "leak": "memory-leak"}[m[1]]
		r = &Report{Kind: kind, Detector: "libfuzzer", Frames: sanitizerFrames(output)}
	case sigText.MatchString(output):
		m := sigText.FindStringSubmatch(output)
		r = &Report{Kind: signalKind(m[1]), Detector: "signal", Frames: sanitizerFrames(output)}
	default:
		return nil, false
	}
	r.finish(output)
	return r, true
}

func signalKind(s string) string {
	s = strings.ToLower(s)
	switch {
	case strings.Contains(s, "segv") || strings.Contains(s, "segmentation"):
		return "segv"
	case strings.Contains(s, "abrt") || strings.Contains(s, "abort"):
		return "abort"
	case strings.Contains(s, "bus"):
		return "bus-error"
	case strings.Contains(s, "ill"):
		return "illegal-instruction"
	}
	return "arithmetic-error"
}

func parseASan(out string) *Report {
	m := asanErr.FindStringSubmatch(out)
	r := &Report{Kind: m[1], Detector: "address_sanitizer", Frames: sanitizerFrames(out)}
	if a := asanAcc.FindStringSubmatch(out); a != nil {
		r.Access = strings.ToLower(a[1])
	}
	if r.Kind == "attempting" || strings.Contains(out, "attempting double-free") {
		r.Kind = "double-free"
	}
	if r.Kind == "SEGV" || r.Kind == "segv" {
		r.Kind = "segv"
	}
	if r.Kind == "segv" && m[2] != "" {
		if addr, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(m[2]), "0x"), 16, 64); err == nil && addr < 0x1000 {
			r.Kind = "null-dereference"
		}
	}
	if strings.Contains(out, "The signal is caused by a WRITE") {
		r.Access = "write"
	} else if strings.Contains(out, "The signal is caused by a READ") {
		r.Access = "read"
	}
	return r
}

// sanitizerFrames reads the first "#N 0x... in fn file:line" stack.
func sanitizerFrames(out string) []Frame {
	var fr []Frame
	started := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		m := asanFrame.FindStringSubmatch(line)
		if m == nil {
			if started && strings.TrimSpace(line) == "" {
				break
			}
			continue
		}
		if m[1] == "0" && started {
			break // a second stack (allocation or free site) starts
		}
		started = true
		f := Frame{Function: withoutArguments(m[2]), File: m[3]}
		f.Line, _ = strconv.Atoi(m[4])
		fr = append(fr, f)
	}
	return fr
}

// withoutArguments is the name of a C++ function without the types of its
// arguments: "kv::parse(char const*, unsigned long)" is "kv::parse".
func withoutArguments(fn string) string {
	name := strings.TrimSuffix(strings.TrimSuffix(fn, " const"), " &")
	if !strings.HasSuffix(name, ")") {
		return fn
	}
	depth := 0
	for i := len(name) - 1; i > 0; i-- {
		switch name[i] {
		case ')':
			depth++
		case '(':
			if depth--; depth == 0 {
				if name = name[:i]; strings.HasSuffix(name, "operator") {
					return fn
				}
				return name
			}
		}
	}
	return fn
}

func parseUBSan(out string) *Report {
	m := ubsanErr.FindStringSubmatch(out)
	line, _ := strconv.Atoi(m[2])
	msg := strings.ToLower(m[3])
	kind := "undefined-behaviour"
	switch {
	case strings.Contains(msg, "integer overflow"):
		kind = "integer-overflow"
	case strings.Contains(msg, "out of bounds"):
		kind = "index-out-of-range"
	case strings.Contains(msg, "null pointer"):
		kind = "null-dereference"
	case strings.Contains(msg, "shift"):
		kind = "invalid-shift"
	case strings.Contains(msg, "division by zero"):
		kind = "division-by-zero"
	}
	fr := sanitizerFrames(out)
	if len(fr) == 0 {
		fr = []Frame{{Function: "?", File: m[1], Line: line}}
	}
	return &Report{Kind: kind, Detector: "undefined_sanitizer", Frames: fr}
}

func parseGo(out string) *Report {
	r := &Report{Detector: "go", Kind: "panic"}
	msg := ""
	if m := goPanic.FindStringSubmatch(out); m != nil {
		msg = m[1]
	} else if m := goFatal.FindStringSubmatch(out); m != nil {
		msg = m[1]
		r.Kind = "fatal-error"
	}
	lm := strings.ToLower(msg)
	switch {
	case strings.Contains(lm, "index out of range"):
		r.Kind = "index-out-of-range"
	case strings.Contains(lm, "slice bounds out of range"):
		r.Kind = "slice-bounds-out-of-range"
	case strings.Contains(lm, "nil pointer dereference") || strings.Contains(lm, "invalid memory address"):
		r.Kind = "nil-dereference"
	case strings.Contains(lm, "stack overflow") || strings.Contains(lm, "stack exceeds"):
		r.Kind = "stack-overflow"
	case strings.Contains(lm, "out of memory"):
		r.Kind = "out-of-memory"
	case strings.Contains(lm, "integer divide by zero"):
		r.Kind = "division-by-zero"
	case strings.Contains(lm, "concurrent map"):
		r.Kind = "data-race"
	}
	lines := strings.Split(out, "\n")
	for i := 0; i+1 < len(lines); i++ {
		fn := strings.TrimSpace(strings.TrimRight(lines[i], "\r"))
		fm := goFile.FindStringSubmatch(strings.TrimRight(lines[i+1], "\r"))
		if fm == nil || fn == "" || strings.HasPrefix(fn, "goroutine ") {
			continue
		}
		name := fn
		if j := strings.LastIndex(name, "("); j > 0 {
			name = name[:j]
		}
		if goInternal(name) {
			continue
		}
		ln, _ := strconv.Atoi(fm[2])
		r.Frames = append(r.Frames, Frame{Function: name, File: fm[1], Line: ln})
		i++
	}
	return r
}

func goInternal(fn string) bool {
	for _, p := range []string{"runtime.", "runtime/debug.", "testing.", "internal/fuzz.", "panic(", "created by "} {
		if strings.HasPrefix(fn, p) {
			return true
		}
	}
	return fn == "panic"
}

func parseKernel(out string) *Report {
	r := &Report{Detector: "kernel"}
	switch {
	case kasan.MatchString(out):
		m := kasan.FindStringSubmatch(out)
		r.Kind = m[1]
		if a := kasanAcc.FindStringSubmatch(out); a != nil {
			r.Access = strings.ToLower(a[1])
		}
		r.Frames = append(r.Frames, Frame{Function: m[2]})
	case syzTitle.MatchString(out):
		m := syzTitle.FindStringSubmatch(out)
		r.Kind, r.Access = m[1], strings.ToLower(m[2])
		r.Frames = append(r.Frames, Frame{Function: m[3]})
	case kNull.MatchString(out):
		r.Kind = "null-dereference"
	default:
		r.Kind = "general-protection-fault"
	}
	inTrace := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.Contains(line, "Call Trace:") {
			inTrace = true
			continue
		}
		if !inTrace {
			continue
		}
		m := kFrame.FindStringSubmatch(line)
		if m == nil {
			if strings.TrimSpace(line) == "" || strings.Contains(line, "</TASK>") {
				break
			}
			continue
		}
		fn := m[1]
		if kernelInternal(fn) {
			continue
		}
		if n := len(r.Frames); n > 0 && r.Frames[n-1].Function == fn {
			if r.Frames[n-1].File == "" && m[2] != "" {
				r.Frames[n-1].File = m[2]
				r.Frames[n-1].Line, _ = strconv.Atoi(m[3])
			}
			continue
		}
		f := Frame{Function: fn, File: m[2]}
		f.Line, _ = strconv.Atoi(m[3])
		r.Frames = append(r.Frames, f)
	}
	return r
}

func kernelInternal(fn string) bool {
	for _, p := range []string{"dump_stack", "print_report", "print_address", "kasan_", "__kasan", "check_memory_region", "__asan", "show_stack", "report_bug", "__warn", "entry_SYSCALL", "do_syscall"} {
		if strings.HasPrefix(fn, p) {
			return true
		}
	}
	return false
}

// internalFrame is a frame that belongs to the sanitizer or the C library
// rather than the program, skipped when signing a crash.
func internalFrame(fn string) bool {
	for _, p := range []string{"__asan", "__interceptor_", "__sanitizer", "__ubsan", "__msan", "__lsan", "__libc_", "_start", "fuzzer::", "LLVMFuzzerRunDriver",
		"__GI_", "raise", "abort", "__pthread", "_libc_start", "__wrap_"} {
		if strings.HasPrefix(fn, p) {
			return true
		}
	}
	switch fn {
	case "main", "memcpy", "memmove", "memset", "strcpy", "strcat", "strlen", "free", "malloc", "calloc", "realloc", "printf", "sprintf":
		return true
	}
	return false
}

// OwnFrames are the frames of the program itself.
func (r *Report) OwnFrames() []Frame {
	var out []Frame
	for _, f := range r.Frames {
		if !internalFrame(f.Function) && !goInternal(f.Function) && !rustRuntime(f.Function) {
			out = append(out, f)
		}
	}
	return out
}

// TopFrame is the first frame of the program's own code, or nil.
func (r *Report) TopFrame() *Frame {
	if own := r.OwnFrames(); len(own) > 0 {
		return &own[0]
	}
	if len(r.Frames) > 0 {
		return &r.Frames[0]
	}
	return nil
}

// signatureFrames is how many of the program's frames go into a signature.
const signatureFrames = 3

func (r *Report) finish(out string) {
	if r.Frames == nil {
		r.Frames = []Frame{}
	}
	h := sha256.New()
	h.Write([]byte(r.Kind))
	own := r.OwnFrames()
	for i, f := range own {
		if i == signatureFrames {
			break
		}
		h.Write([]byte{0})
		h.Write([]byte(f.Function))
	}
	r.Signature = hex.EncodeToString(h.Sum(nil))[:16]
	r.CWE, r.Severity = classify(r.Kind, r.Access)
	where := ""
	if f := r.TopFrame(); f != nil {
		where = " in " + f.Function
	}
	acc := ""
	if r.Access != "" {
		acc = " (" + r.Access + ")"
	}
	r.Title = KindText(r.Kind) + acc + where
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.Contains(t, "ERROR:") || strings.Contains(t, "runtime error:") || strings.HasPrefix(t, "panic:") || strings.Contains(t, "BUG:") ||
			strings.HasPrefix(t, "KASAN:") || strings.Contains(t, "WARNING: MemorySanitizer") || strings.Contains(t, "fatal error:") {
			r.Summary = clip(strings.TrimLeft(t, "= 0123456789"), 300)
			break
		}
	}
	if r.Summary == "" {
		r.Summary = r.Title
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// classify maps a crash kind to a weakness and a severity. Writes past a
// buffer and use-after-free can usually be turned into code execution;
// reads leak memory; the rest stop the program.
func classify(kind, access string) (string, core.Severity) {
	write := access == "write"
	switch kind {
	case "heap-buffer-overflow", "slab-out-of-bounds":
		if write {
			return "CWE-122", core.SevHigh
		}
		return "CWE-125", core.SevMedium
	case "stack-buffer-overflow", "stack-out-of-bounds", "dynamic-stack-buffer-overflow", "stack-buffer-underflow":
		if write {
			return "CWE-121", core.SevHigh
		}
		return "CWE-125", core.SevMedium
	case "global-buffer-overflow", "global-out-of-bounds", "container-overflow", "vmalloc-out-of-bounds":
		if write {
			return "CWE-787", core.SevHigh
		}
		return "CWE-125", core.SevMedium
	case "heap-use-after-free", "use-after-free", "stack-use-after-return", "stack-use-after-scope":
		return "CWE-416", core.SevHigh
	case "double-free":
		return "CWE-415", core.SevHigh
	case "null-dereference", "nil-dereference":
		return "CWE-476", core.SevMedium
	case "segv", "general-protection-fault", "bus-error", "crash":
		if write {
			return "CWE-787", core.SevHigh
		}
		return "CWE-119", core.SevMedium
	case "stack-overflow":
		return "CWE-674", core.SevMedium
	case "index-out-of-range", "slice-bounds-out-of-range":
		return "CWE-129", core.SevMedium
	case "integer-overflow":
		return "CWE-190", core.SevMedium
	case "use-of-uninitialized-value":
		return "CWE-457", core.SevMedium
	case "division-by-zero", "arithmetic-error":
		return "CWE-369", core.SevLow
	case "memory-leak":
		return "CWE-401", core.SevLow
	case "timeout":
		return "CWE-835", core.SevLow
	case "out-of-memory":
		return "CWE-400", core.SevLow
	case "data-race":
		return "CWE-362", core.SevMedium
	}
	return "CWE-248", core.SevLow
}

// KindText is the plain-language name of a crash kind.
func KindText(kind string) string {
	switch kind {
	case "heap-buffer-overflow", "slab-out-of-bounds":
		return "Heap buffer overflow"
	case "stack-buffer-overflow", "stack-out-of-bounds", "dynamic-stack-buffer-overflow":
		return "Stack buffer overflow"
	case "stack-buffer-underflow":
		return "Stack buffer underflow"
	case "global-buffer-overflow", "global-out-of-bounds":
		return "Global buffer overflow"
	case "heap-use-after-free", "use-after-free":
		return "Use after free"
	case "stack-use-after-return", "stack-use-after-scope":
		return "Stack memory used after it ended"
	case "double-free":
		return "Memory freed twice"
	case "null-dereference":
		return "Null pointer dereference"
	case "nil-dereference":
		return "Nil pointer dereference"
	case "segv":
		return "Crash on a bad memory access"
	case "general-protection-fault":
		return "Kernel protection fault"
	case "stack-overflow":
		return "Stack exhausted by recursion"
	case "index-out-of-range":
		return "Index out of range"
	case "slice-bounds-out-of-range":
		return "Slice bounds out of range"
	case "integer-overflow":
		return "Integer overflow"
	case "use-of-uninitialized-value":
		return "Uninitialised memory used"
	case "memory-leak":
		return "Memory leak"
	case "timeout":
		return "Hang (input takes too long)"
	case "out-of-memory":
		return "Runs out of memory"
	case "division-by-zero", "arithmetic-error":
		return "Division by zero"
	case "abort":
		return "Program aborted"
	case "data-race":
		return "Concurrent map access"
	case "unhandled-error":
		return "Unhandled error"
	case "unexpected-exit":
		return "The code under test ends the program"
	case "panic", "fatal-error":
		return "Unhandled panic"
	}
	return "Crash"
}
