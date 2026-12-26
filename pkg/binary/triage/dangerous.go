// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package triage

import (
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Sink classes.
const (
	ClassBufferOverflow = "buffer_overflow"
	ClassFormatString   = "format_string"
	ClassCommandExec    = "command_execution"
	ClassTempFile       = "insecure_temp_file"
	ClassUnboundedRead  = "unbounded_read"
)

type sink struct {
	class string
	cwe   string
	sev   core.Severity
	why   string
}

var (
	overflow = sink{ClassBufferOverflow, "CWE-120", core.SevMedium, "copies into a buffer without checking its size"}
	cmdExec  = sink{ClassCommandExec, "CWE-78", core.SevMedium, "runs a command line; untrusted text in it lets an attacker run their own commands"}
	tmpFile  = sink{ClassTempFile, "CWE-377", core.SevLow, "creates predictable temporary file names that another user can race"}
	fmtStr   = sink{ClassFormatString, "CWE-134", core.SevMedium, "takes a format string; if untrusted text reaches it, memory can be read or written"}
)

// dangerous maps imported function names to why they are risky.
var dangerous = map[string]sink{
	"gets":           {ClassUnboundedRead, "CWE-242", core.SevHigh, "reads a line of any length into a fixed buffer; it can never be used safely"},
	"_getws":         {ClassUnboundedRead, "CWE-242", core.SevHigh, "reads a line of any length into a fixed buffer; it can never be used safely"},
	"strcpy":         overflow,
	"strcat":         overflow,
	"wcscpy":         overflow,
	"wcscat":         overflow,
	"stpcpy":         overflow,
	"sprintf":        overflow,
	"vsprintf":       overflow,
	"swprintf":       overflow,
	"lstrcpya":       overflow,
	"lstrcpyw":       overflow,
	"lstrcata":       overflow,
	"lstrcatw":       overflow,
	"wsprintfa":      overflow,
	"wsprintfw":      overflow,
	"strcpya":        overflow,
	"strcpyw":        overflow,
	"_mbscpy":        overflow,
	"scanf":          {ClassBufferOverflow, "CWE-120", core.SevLow, "reads input by format; a %s without a width overflows its buffer"},
	"sscanf":         {ClassBufferOverflow, "CWE-120", core.SevLow, "reads input by format; a %s without a width overflows its buffer"},
	"fscanf":         {ClassBufferOverflow, "CWE-120", core.SevLow, "reads input by format; a %s without a width overflows its buffer"},
	"memcpy":         {ClassBufferOverflow, "CWE-787", core.SevLow, "copies a length the caller gives; a length taken from input overflows the destination"},
	"alloca":         {ClassBufferOverflow, "CWE-770", core.SevLow, "allocates on the stack; a size taken from input can run past the stack"},
	"printf":         {ClassFormatString, "CWE-134", core.SevLow, "takes a format string; if untrusted text reaches it, memory can be read or written"},
	"fprintf":        {ClassFormatString, "CWE-134", core.SevLow, "takes a format string; if untrusted text reaches it, memory can be read or written"},
	"syslog":         fmtStr,
	"system":         cmdExec,
	"popen":          cmdExec,
	"_popen":         cmdExec,
	"_wsystem":       cmdExec,
	"execl":          cmdExec,
	"execlp":         cmdExec,
	"execvp":         cmdExec,
	"winexec":        cmdExec,
	"shellexecutea":  cmdExec,
	"shellexecutew":  cmdExec,
	"createprocessa": {ClassCommandExec, "CWE-78", core.SevLow, "starts a program from a command line; untrusted text in it can change what runs"},
	"createprocessw": {ClassCommandExec, "CWE-78", core.SevLow, "starts a program from a command line; untrusted text in it can change what runs"},
	"mktemp":         tmpFile,
	"tmpnam":         tmpFile,
	"tempnam":        tmpFile,
}

func lookupDangerous(name string) (DangerousCall, bool) {
	key := strings.ToLower(name)
	s, ok := dangerous[key]
	if !ok {
		return DangerousCall{}, false
	}
	return DangerousCall{Name: name, Class: s.class, CWE: s.cwe, Severity: s.sev, Why: s.why}, true
}

// IsSink reports whether a function name is a risky sink, with its class.
func IsSink(name string) (DangerousCall, bool) {
	n := strings.TrimPrefix(name, "_")
	if d, ok := lookupDangerous(name); ok {
		return d, true
	}
	return lookupDangerous(n)
}

// inputSources are functions that bring outside data into a program.
var inputSources = map[string]bool{
	"read": true, "recv": true, "recvfrom": true, "recvmsg": true, "fread": true, "fgets": true, "getline": true,
	"getenv": true, "getc": true, "fgetc": true, "getchar": true, "scanf": true, "fscanf": true, "gets": true,
	"readfile": true, "internetreadfile": true, "wsarecv": true, "_read": true, "mmap": true, "fopen": true,
}

// IsSource reports whether a function brings untrusted input in.
func IsSource(name string) bool {
	n := strings.ToLower(strings.TrimPrefix(name, "_"))
	return inputSources[n] || inputSources[strings.ToLower(name)]
}
