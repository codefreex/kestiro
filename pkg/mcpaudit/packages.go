// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package mcpaudit

import (
	"path/filepath"
	"regexp"
	"strings"
)

// launcherBase strips a folder and a Windows extension: C:\x\npx.cmd -> npx.
func launcherBase(cmd string) string {
	b := strings.ToLower(filepath.Base(strings.ReplaceAll(cmd, `\`, "/")))
	for _, ext := range []string{".cmd", ".exe", ".bat", ".ps1"} {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

// unpinned reports a package that a launcher downloads without an exact
// version. It returns the package as written and a short reason, or "".
func unpinned(cmd string, args []string) (string, string) {
	base := launcherBase(cmd)
	switch base {
	case "npx", "bunx", "pnpx":
		return npmSpec(args, map[string]bool{"-p": true, "--package": true, "--registry": true, "--cache": true, "--userconfig": true})
	case "pnpm", "yarn":
		if len(args) > 0 && args[0] == "dlx" {
			return npmSpec(args[1:], map[string]bool{"-p": true, "--package": true})
		}
	case "bun":
		if len(args) > 0 && (args[0] == "x" || args[0] == "run" && len(args) > 1 && strings.Contains(args[1], "@")) {
			return npmSpec(args[1:], nil)
		}
	case "npm":
		if len(args) > 0 && (args[0] == "exec" || args[0] == "x") {
			return npmSpec(args[1:], map[string]bool{"-p": true, "--package": true})
		}
	case "uvx":
		return pySpec(args)
	case "uv":
		if len(args) > 1 && args[0] == "tool" && args[1] == "run" {
			return pySpec(args[2:])
		}
	case "pipx":
		if len(args) > 0 && args[0] == "run" {
			return pySpec(args[1:])
		}
	case "docker", "podman":
		return imageSpec(args)
	}
	return "", ""
}

var pyVersion = regexp.MustCompile(`^\d+(\.\d+)*$`)

var semverExact = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$`)

// npmSpec finds the package spec in npx-style arguments.
func npmSpec(args []string, valued map[string]bool) (string, string) {
	pkg := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				pkg = args[i+1]
			}
			break
		}
		if strings.HasPrefix(a, "-") {
			if k, v, ok := strings.Cut(a, "="); ok && (k == "--package" || k == "-p") {
				pkg = v
				break
			}
			if valued[a] && i+1 < len(args) {
				if a == "-p" || a == "--package" {
					pkg = args[i+1]
					break
				}
				i++
			}
			continue
		}
		pkg = a
		break
	}
	if pkg == "" || isLocalRef(pkg) {
		return "", ""
	}
	ver := ""
	if at := strings.LastIndex(pkg, "@"); at > 0 { // "@scope/name" starts with @, so only a later @ is a version
		ver = pkg[at+1:]
	}
	switch {
	case ver == "":
		return pkg, "with no version, so it always takes the newest release"
	case ver == "latest" || ver == "next" || ver == "*" || ver == "x":
		return pkg, "with the moving tag \"" + ver + "\""
	case !semverExact.MatchString(ver):
		return pkg, "with a version range, so it can take a newer release"
	}
	return "", ""
}

// pySpec finds the package spec in uvx- and pipx-style arguments.
func pySpec(args []string) (string, string) {
	valued := map[string]bool{"--with": true, "-w": true, "--python": true, "-p": true, "--index": true, "--index-url": true,
		"--extra-index-url": true, "--spec": true, "--pip-args": true, "--with-requirements": true, "--directory": true}
	pkg := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if k, v, ok := strings.Cut(a, "="); ok && (k == "--from" || k == "--spec") {
				pkg = v
				break
			}
			if (a == "--from" || a == "--spec") && i+1 < len(args) {
				pkg = args[i+1]
				break
			}
			if valued[a] {
				i++
			}
			continue
		}
		pkg = a
		break
	}
	if pkg == "" || isLocalRef(pkg) {
		return "", ""
	}
	if strings.Contains(pkg, "==") || strings.Contains(pkg, "===") {
		return "", ""
	}
	if i := strings.Index(pkg, "@"); i > 0 {
		v := pkg[i+1:]
		if v == "latest" {
			return pkg, "with the moving tag \"latest\""
		}
		if semverExact.MatchString(v) || pyVersion.MatchString(v) {
			return "", ""
		}
	}
	if strings.ContainsAny(pkg, "<>~^") {
		return pkg, "with a version range, so it can take a newer release"
	}
	return pkg, "with no version, so it always takes the newest release"
}

// imageSpec finds the image in docker/podman run arguments.
func imageSpec(args []string) (string, string) {
	valued := map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "--name": true, "--network": true,
		"--net": true, "-p": true, "--publish": true, "--mount": true, "--entrypoint": true, "-w": true, "--workdir": true,
		"-u": true, "--user": true, "--env-file": true, "--platform": true, "-l": true, "--label": true, "--add-host": true,
		"--cpus": true, "-m": true, "--memory": true, "--pull": true, "--cap-add": true, "--cap-drop": true, "--device": true,
		"-h": true, "--hostname": true, "--restart": true, "--security-opt": true, "--tmpfs": true, "--ulimit": true}
	i := 0
	for i < len(args) && args[i] != "run" {
		i++
	}
	if i == len(args) {
		return "", ""
	}
	for i++; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && valued[a] {
				i++
			}
			continue
		}
		if strings.Contains(a, "@sha256:") {
			return "", ""
		}
		last := a[strings.LastIndex(a, "/")+1:]
		if !strings.Contains(last, ":") {
			return a, "with no tag, so it pulls whatever \"latest\" points to"
		}
		if strings.HasSuffix(last, ":latest") {
			return a, "with the moving tag \"latest\""
		}
		return "", ""
	}
	return "", ""
}

func isLocalRef(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, ".") || strings.HasPrefix(l, "/") || strings.HasPrefix(l, "~") ||
		strings.HasPrefix(l, "file:") || strings.HasPrefix(l, "git+") || strings.HasPrefix(l, "http://") ||
		strings.HasPrefix(l, "https://") || (len(l) > 2 && l[1] == ':' && (l[2] == '\\' || l[2] == '/'))
}
