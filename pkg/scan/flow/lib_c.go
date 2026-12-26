// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

func init() {
	registerLang(&language{name: "c", exts: []string{".c", ".h"}, parse: parseC, concat: true, loose: true, global: true,
		lib: cLib, member: cMember, index: cIndex, param: cParam, entry: cEntry, reads: cReads})
	registerLang(&language{name: "cpp", exts: []string{".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".ipp"}, parse: parseC,
		concat: true, loose: true, global: true, lib: cLib, member: cMember, index: cIndex, param: cParam, entry: cEntry, reads: cReads})
}

func cLib(e *engine, c *callCtx) val {
	name := c.name
	if name == "" && c.x != nil {
		name = c.x.S
	}
	switch name {
	case "getenv", "secure_getenv":
		return val{t: e.origin(c.fr, c.x.Line, "getenv")}
	case "get_param_value", "get_header_value":
		return val{t: e.origin(c.fr, c.x.Line, name)}
	case "system", "popen", "_popen", "WinExec":
		e.report(c, Command, c.st.all(c.arg(0)))
	case "execl", "execlp", "execle", "execv", "execvp", "execvpe":
		e.report(c, Command, e.argTaint(c))
	case "fopen", "freopen", "open", "unlink", "remove", "opendir":
		e.report(c, Path, c.st.all(c.arg(0)))
	case "sqlite3_exec", "mysql_query", "mysql_real_query", "PQexec":
		e.report(c, SQL, c.st.all(c.arg(1)))
	case "sqlite3_prepare_v2", "sqlite3_prepare":
		// The query text is argument 1; a bound value is not a sink.
		if c.arg(1).c == nil || c.arg(1).c.k != 's' {
			e.report(c, SQL, c.st.all(c.arg(1)))
		}
	case "printf", "vprintf":
		if c.arg(0).c == nil || c.arg(0).c.k != 's' {
			e.report(c, Code, c.st.all(c.arg(0)))
		}
	case "fprintf", "sprintf", "snprintf", "asprintf", "syslog":
		fmtAt := 1
		if name == "snprintf" {
			fmtAt = 2
		}
		if c.arg(fmtAt).c == nil || c.arg(fmtAt).c.k != 's' {
			e.report(c, Code, c.st.all(c.arg(fmtAt)))
		}
		out := val{t: e.argTaint(c)}
		cTaintDest(c, 0, out)
		return out
	case "strcpy", "strcat", "gets", "wcscpy":
		src := 1
		if name == "gets" {
			src = 0
		}
		e.report(c, Path, c.st.all(c.arg(src)))
		cTaintDest(c, 0, c.arg(src))
	case "malloc", "realloc", "alloca":
		// A size that is still request data is reported as a path-like
		// misuse of the length; the pattern rule names the allocation.
		if len(c.st.all(c.arg(0))) > 0 {
			e.report(c, Path, c.st.all(c.arg(0)))
		}
	case "read", "recv", "recvfrom", "fgets", "fread":
		src := val{t: e.origin(c.fr, c.x.Line, name)}
		cTaintDest(c, 1, src)
		if name == "fgets" || name == "fread" {
			cTaintDest(c, 0, src)
		}
		return src
	case "getline":
		src := val{t: e.origin(c.fr, c.x.Line, "getline")}
		cTaintDest(c, 1, src)
		return src
	case "c_str", "data":
		return c.recv
	}
	if name == "system" || strings.HasSuffix(c.full, ".system") {
		e.report(c, Command, e.argTaint(c))
	}
	return val{}
}

// cTaintDest writes taint into a named buffer argument, as snprintf and
// read do in C.
func cTaintDest(c *callCtx, i int, v val) {
	if c.x == nil || i >= len(c.x.L) || c.x.L[i] == nil || c.x.L[i].K != eName {
		return
	}
	name := c.x.L[i].S
	cur := c.st.v[name]
	cur.t = unionT(cur.t, c.st.all(v))
	c.st.v[name] = cur
}

func cMember(e *engine, fr *frame, full string, x *expr) (val, bool) {
	switch full {
	case "req.body", "req.url_params", "req.params", "std.cin", "cin":
		return val{t: e.origin(fr, x.Line, full)}, true
	}
	return val{}, false
}

func cIndex(e *engine, fr *frame, b, k val, x *expr) (val, bool) {
	if x != nil && x.X != nil && x.X.K == eName && (x.X.S == "argv" || x.X.S == "envp") {
		return val{t: e.origin(fr, x.Line, x.X.S)}, true
	}
	return val{}, false
}

func cParam(e *engine, fr *frame, f *fn, i int) (val, bool) {
	if f != nil && f.Name == "main" && i < len(f.Params) && (f.Params[i].Name == "argv" || f.Params[i].Name == "envp") {
		return val{t: e.origin(fr, f.Line, f.Params[i].Name)}, true
	}
	if f != nil && i < len(f.Params) {
		n := f.Params[i].Name
		if n == "req" || n == "request" {
			return val{mod: "req"}, true
		}
	}
	return val{}, false
}

func cEntry(e *engine, f *fn) bool {
	if f == nil {
		return false
	}
	if f.Name == "main" {
		return true
	}
	hit := false
	walkStmts(f.Body, func(x *expr) {
		if cReads(f.File, x) {
			hit = true
		}
	}, nil)
	return hit
}

func cReads(f *file, x *expr) bool {
	if x == nil {
		return false
	}
	switch x.K {
	case eCall:
		switch x.S {
		case "getenv", "secure_getenv", "read", "recv", "fgets", "get_param_value", "getline":
			return true
		}
	case eIndex:
		return x.X != nil && x.X.K == eName && x.X.S == "argv"
	case eField:
		return x.S == "body" || x.S == "get_param_value"
	}
	return false
}
