// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agents

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// The files and commands Kestiro itself installs into coding agents. They
// live here, next to discovery, so the audit can tell Kestiro's own hooks
// from look-alikes: a hook only counts as Kestiro's when it is exactly what
// this program writes, not when it merely mentions "kestiro guard hook" or
// runs a program of that name somewhere else.

// HookSeconds is the time limit Kestiro writes next to its hook, long enough
// to answer on a phone.
const HookSeconds = 150

// KestiroHook is the command line an agent runs to ask exe, with forward
// slashes so it works in cmd, PowerShell and POSIX shells.
func KestiroHook(exe, agent string) string {
	cmd := earlierHook(exe, agent)
	switch agent {
	case ClaudeCode, GeminiCLI, CopilotCLI, Cursor:
		cmd += fmt.Sprintf(" --time %d", HookSeconds) // the time limit written next to it
	}
	return cmd
}

// earlierHook is what earlier versions installed (no time limit). It is
// still Kestiro's own until the hooks are installed again.
func earlierHook(exe, agent string) string {
	return fmt.Sprintf("%q guard hook --agent %s", Slashed(exe), agent)
}

// IsExactKestiroHook reports whether cmd is exactly what the kestiro program
// exe installs for this agent: the same program and the same arguments, with
// nothing before or after them. Use it to decide whether a hook can be
// trusted without checking it; IsKestiroHook is looser and finds Kestiro's
// entries to update or remove.
func IsExactKestiroHook(cmd, exe, agent string) bool {
	if exe == "" || strings.ContainsAny(exe, "\"$`%\r\n") { // a shell would read these as more than a path
		return false
	}
	if agent == CopilotCLI {
		cmd = strings.TrimPrefix(cmd, "& ") // its PowerShell form
	}
	program, args, ok := strings.Cut(cmd, "\" ")
	if !ok || !strings.HasPrefix(program, "\"") {
		return false
	}
	for _, own := range []string{KestiroHook(exe, agent), earlierHook(exe, agent)} {
		p, a, _ := strings.Cut(own, "\" ")
		if args == a && samePath(program, p) {
			return true
		}
	}
	return false
}

// ownProgram is the path of the running program, as the hooks name it.
func ownProgram() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p
}

// Slashed writes a Windows path with forward slashes, whichever system this
// runs on. A backslash in a Unix path is part of a name and stays.
func Slashed(p string) string {
	if isWindowsPath(p) {
		return strings.ReplaceAll(p, `\`, "/")
	}
	return filepath.ToSlash(p)
}

func isWindowsPath(p string) bool {
	return len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') || strings.HasPrefix(p, `\\`)
}

// samePath compares two paths; Windows does not tell upper from lower case.
func samePath(a, b string) bool {
	return a == b || runtime.GOOS == "windows" && strings.EqualFold(a, b)
}

// OpenCodePlugin is the opencode plugin Kestiro installs, running exe.
func OpenCodePlugin(exe string) []byte {
	exeJSON, _ := json.Marshal(exe)
	return []byte(strings.ReplaceAll(openCodePluginTemplate+openCodePluginAfter+openCodePluginEnd, "__KESTIRO__", string(exeJSON)))
}

// openCodePluginV1 is what earlier versions installed (no results). It is
// still Kestiro's own until the hooks are installed again.
func openCodePluginV1(exe string) string {
	exeJSON, _ := json.Marshal(exe)
	return strings.ReplaceAll(openCodePluginTemplate+openCodePluginEnd, "__KESTIRO__", string(exeJSON))
}

var pluginExe = regexp.MustCompile(`(?m)^const KESTIRO = ("(?:[^"\\]|\\.)*");$`)

// IsOpenCodePlugin reports whether raw is exactly the plugin that the kestiro
// program own installs, byte for byte.
func IsOpenCodePlugin(raw []byte, own string) bool {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n") // a checkout may turn line ends into CRLF
	m := pluginExe.FindStringSubmatch(text)
	if m == nil {
		return false
	}
	var exe string
	if json.Unmarshal([]byte(m[1]), &exe) != nil || own == "" || !samePath(exe, own) {
		return false
	}
	return string(OpenCodePlugin(exe)) == text || openCodePluginV1(exe) == text
}

// openCodePluginTemplate is the opencode plugin Kestiro installs. It asks
// `kestiro guard hook --agent opencode` before each tool runs and stops the
// tool when the answer is deny. If Kestiro cannot be started at all, tools
// that change things are stopped and reads go ahead.
const openCodePluginTemplate = `// Kestiro Guard for opencode. Installed by: kestiro guard hooks install
// Remove with: kestiro guard hooks uninstall --agent opencode
// Runs: kestiro guard hook --agent opencode
import { spawnSync } from "node:child_process";

const KESTIRO = __KESTIRO__;
const READS = new Set(["read", "glob", "grep", "list", "webfetch", "todoread"]);

export const KestiroGuard = async ({ directory }) => ({
  "tool.execute.before": async (input, output) => {
    const payload = JSON.stringify({
      tool: input.tool,
      sessionID: input.sessionID,
      callID: input.callID,
      args: output.args,
      cwd: directory,
    });
    const r = spawnSync(KESTIRO, ["guard", "hook", "--agent", "opencode"], {
      input: payload,
      encoding: "utf8",
      timeout: 30000,
    });
    let answer = null;
    if (!r.error && r.status === 0) {
      try {
        answer = JSON.parse(r.stdout || "");
      } catch {
        answer = null;
      }
    }
    // No clear answer (Kestiro missing, crashed, timed out or printed
    // something else): reads go ahead, everything else is stopped.
    if (!answer || typeof answer.decision !== "string") {
      if (READS.has(input.tool)) return;
      throw new Error("Kestiro Guard could not check this action, so it was stopped.");
    }
    if (answer.decision !== "allow") {
      throw new Error(answer.reason || "Kestiro Guard blocked this action.");
    }
  },
`

// openCodePluginAfter tells Kestiro what a tool returned, for the session
// history. It never stops anything.
const openCodePluginAfter = `  "tool.execute.after": async (input, output) => {
    spawnSync(KESTIRO, ["guard", "hook", "--agent", "opencode"], {
      input: JSON.stringify({
        event: "after",
        tool: input.tool,
        sessionID: input.sessionID,
        callID: input.callID,
        args: input.args,
        cwd: directory,
        result: { title: output?.title, output: String(output?.output ?? "").slice(0, 200000) },
      }),
      timeout: 10000,
    });
  },
`

const openCodePluginEnd = `});
`
