// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package safegit runs Git on a project without running anything that comes
// from the project. A folder can come with its own Git settings (an unpacked
// archive, a shared drive), and those can name programs for almost every
// command: git diff alone would start a filter named there. Every part of
// Kestiro that asks Git about a project goes through here.
package safegit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Text runs git in dir and returns its trimmed output. Hooks and the programs
// that the project's own Git settings name for filtering, comparing, merging,
// checking signatures and fetching are switched off. Commits are never signed
// interactively and line endings are left alone.
func Text(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := Output(ctx, dir, nil, args...)
	return strings.TrimSpace(string(out)), err
}

// Output is Text without trimming, with extra environment variables.
func Output(ctx context.Context, dir string, env []string, args ...string) ([]byte, error) {
	cmd, err := Command(ctx, dir, args...)
	if err != nil {
		return nil, err
	}
	cmd.Env = append(cmd.Env, env...)
	if addsFiles[args[0]] {
		defer giveBack(ctx, dir)()
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 400 {
			msg = msg[:400] + "..."
		}
		return out.Bytes(), fmt.Errorf("git %s: %s", args[0], redact.String(msg))
	}
	return out.Bytes(), nil
}

// noFiles are the commands that never read or write a file of the project
// here, so its Git settings have nothing to run.
var noFiles = map[string]bool{"rev-parse": true, "symbolic-ref": true, "remote": true, "config": true, "check-ref-format": true, "update-ref": true,
	"branch": true, "rev-list": true, "ls-tree": true, "ls-files": true}

// addsFiles are the commands with which Kestiro writes to a project's Git
// folder.
var addsFiles = map[string]bool{"add": true, "commit": true, "branch": true, "update-ref": true, "worktree": true}

// Command prepares git args in dir; args[0] is the Git command. The caller
// starts it and may add to its environment.
func Command(ctx context.Context, dir string, args ...string) (*exec.Cmd, error) {
	if len(args) == 0 {
		return nil, errors.New("git: no command given")
	}
	var off []string
	if !noFiles[args[0]] {
		var err error
		if off, err = projectProgramsOff(ctx, dir); err != nil {
			return nil, err
		}
		switch args[0] {
		case "diff":
			// Without the last one Git looks for changes inside submodules, and
			// for that it reads the settings each of them came with.
			args = append([]string{args[0], "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty"}, args[1:]...)
		case "show", "log", "diff-tree":
			args = append([]string{args[0], "--no-ext-diff", "--no-textconv"}, args[1:]...)
		case "status":
			args = append([]string{args[0], "--ignore-submodules=dirty"}, args[1:]...)
		}
	}
	return command(ctx, dir, append(off, args...)...), nil
}

// ownPrograms matches the settings that name a program Git starts for a file.
const ownPrograms = `^(filter\..*\.(smudge|clean|process)|merge\..*\.driver)$`

// projectProgramsOff returns the options that switch off the programs in the
// project's own Git settings. The user's own settings are not touched.
func projectProgramsOff(ctx context.Context, dir string) ([]string, error) {
	var off []string
	for _, scope := range []string{"--local", "--worktree"} {
		// An error means there are none, or that dir is not a repository; the
		// command itself then says so.
		out, _ := command(ctx, dir, "config", scope, "--includes", "--name-only", "-z", "--get-regexp", ownPrograms).Output()
		for _, name := range strings.Split(string(out), "\x00") {
			if name == "" {
				continue
			}
			if strings.Contains(name, "=") { // -c cannot name it
				if len(name) > 80 {
					name = name[:80] + "..."
				}
				return nil, core.Refused("the project's Git settings name a program with an unusual name (%s). Kestiro does not run programs from a project's settings; remove it from .git/config and try again", name)
			}
			off = append(off, "-c", name+"=")
			if f, ok := strings.CutPrefix(name, "filter."); ok {
				off = append(off, "-c", "filter."+f[:strings.LastIndex(f, ".")]+".required=false")
			}
		}
	}
	return off, nil
}

// command is git with the options and the environment every call gets.
func command(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{
		"-c", "core.hooksPath=" + os.DevNull, // no hook can be there
		"-c", "commit.gpgsign=false",
		"-c", "tag.gpgsign=false",
		"-c", "log.showSignature=false", // it would start the project's gpg.program
		"-c", "core.fsmonitor=false",
		"-c", "credential.helper=",
		"-c", "submodule.recurse=false",
		"-c", "core.quotePath=off", // names stay readable, not caf\303\251.js
	}, args...)...)
	cmd.Dir = dir
	// Nothing here needs the network. A repository with missing parts would
	// fetch them on its own, with a program and an address of its choosing.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none")
	return cmd
}
