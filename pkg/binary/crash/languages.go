// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package crash

import (
	"regexp"
	"strconv"
	"strings"
)

// Kestiro's own fuzz runners (pkg/fuzz/drivers) report an error that nobody
// caught in one form for every language:
//
//	KESTIRO-CRASH IndexError: list index out of range
//	  at parse_record kv/record.py:12
//	KESTIRO-CRASH-END
var (
	runnerErr   = regexp.MustCompile(`(?m)^KESTIRO-CRASH (\S+?): (.*)$`)
	runnerFrame = regexp.MustCompile(`^  at (\S*) (.+):(\d+)$`)
	// The list of calls is so long that its first line may be cut off.
	netOverflow = regexp.MustCompile(`(?m)^Stack overflow\.|(?:^[ \t]+at [\w.+<>\x60\[\],|$]+\([^\n]*\)\r?\n){60}`)
	netFrame    = regexp.MustCompile(`^\s+at ([\w.+<>\x60\[\],|$]+)\(`)
	rustHash    = regexp.MustCompile(`::h[0-9a-f]{16}$`)
)

var runnerKinds = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`^Timeout:|maximum execution time`), "timeout"},
	{regexp.MustCompile(`^UnexpectedExit:`), "unexpected-exit"},
	{regexp.MustCompile(`^Signal: .* signal 11\b`), "segv"},
	{regexp.MustCompile(`^Signal: .* signal 6\b`), "abort"},
	{regexp.MustCompile(`^Signal: .* signal 9\b|^(?:MemoryError|NoMemoryError|OutOfMemoryException):|(?i)allowed memory size|heap out of memory|invalid array length`), "out-of-memory"},
	{regexp.MustCompile(`^(?:RecursionError|SystemStackError|InsufficientExecutionStackException):|(?i)maximum call stack|infinite recursion`), "stack-overflow"},
	{regexp.MustCompile(`(?i)range (?:start|end) index|slice index starts at|not a char boundary`), "slice-bounds-out-of-range"},
	{regexp.MustCompile(`^(?:IndexError|IndexOutOfRangeException|ArgumentOutOfRangeException):|(?i)index out of bounds`), "index-out-of-range"},
	{regexp.MustCompile(`^(?:ZeroDivisionError|DivideByZeroException|DivisionByZeroError):|(?i)divide by zero|divisor of zero`), "division-by-zero"},
	{regexp.MustCompile(`(?i)with overflow$`), "integer-overflow"},
	{regexp.MustCompile(`^NullReferenceException:|'NoneType'|(?i)(?:for|of|on) (?:nil|null|undefined)\b|properties of (?:null|undefined)|is (?:null|undefined)$|` + "`None` value"), "null-dereference"},
	{regexp.MustCompile(`^panic:`), "panic"},
}

func parseRunner(out string) *Report {
	r := &Report{Detector: "runner", Kind: "unhandled-error"}
	m := runnerErr.FindStringSubmatchIndex(out)
	r.Summary = clip(strings.TrimSpace(out[m[2]:m[3]]+": "+strings.TrimSpace(out[m[4]:m[5]])), 300)
	for _, k := range runnerKinds {
		if k.re.MatchString(r.Summary) {
			r.Kind = k.kind
			break
		}
	}
	for _, l := range strings.Split(out[m[1]:], "\n")[1:] {
		l = strings.TrimRight(l, "\r")
		if strings.HasPrefix(l, "KESTIRO-CRASH") {
			break
		}
		if f := runnerFrame.FindStringSubmatch(l); f != nil {
			n, _ := strconv.Atoi(f[3])
			r.Frames = append(r.Frames, Frame{Function: rustHash.ReplaceAllString(f[1], ""), File: f[2], Line: n})
		}
	}
	return r
}

// parseNetOverflow reads what .NET prints when the stack is used up. That
// ends the process, so no exception reaches the runner.
func parseNetOverflow(out string) *Report {
	r := &Report{Detector: "runner", Kind: "stack-overflow", Summary: "Stack overflow"}
	seen := map[string]bool{}
	for _, l := range strings.Split(out[netOverflow.FindStringIndex(out)[0]:], "\n") {
		if m := netFrame.FindStringSubmatch(l); m != nil && !strings.HasPrefix(m[1], "System.") && !strings.HasPrefix(m[1], "KestiroDriver.") && !seen[m[1]] {
			seen[m[1]] = true
			r.Frames = append(r.Frames, Frame{Function: m[1]})
		}
	}
	return r
}

// rustRuntime are frames of Rust's own library in a memory error report.
func rustRuntime(fn string) bool {
	for _, p := range []string{"core::", "std::", "alloc::", "<core::", "<std::", "<alloc::", "rust_begin_unwind", "__rust", "libfuzzer_sys::"} {
		if strings.HasPrefix(fn, p) {
			return true
		}
	}
	return false
}
