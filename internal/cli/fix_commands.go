// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/verify"
)

// fixTools are the programs that run the builds and tests of a language.
var fixTools = map[string][]string{
	"javascript": {"npm", "pnpm", "yarn", "bun"}, "go": {"go"}, "rust": {"cargo"}, "python": {"python", "pytest", "poetry", "uv", "pipenv"},
	"java": {"mvn", "gradle", "./gradlew"}, "kotlin": {"mvn", "gradle", "./gradlew"}, "dotnet": {"dotnet"}, "ruby": {"bundle"}, "php": {"vendor/bin/phpunit"},
}

// fixCommands chooses the build and the tests that check a fix in file. What a
// person set counts first (test and build come from the command line, pc from
// the project's settings). Otherwise a repository can hold several projects,
// in several languages: only the commands of the one that file belongs to say
// something about the fix, and only they can run in its container. An empty
// test command leaves the choice to the fix engine, which knows the usual one
// of that project.
func fixCommands(root, file, test, build string, pc *config.Project) (string, string) {
	lang := verify.DetectLang(root, file)
	detect := func(dir string) *config.Project {
		if p, err := config.Detect(filepath.Join(root, filepath.FromSlash(dir))); err == nil && p != nil {
			return p
		}
		return &config.Project{}
	}
	// fits is false for a command of another language.
	fits := func(cmd string) bool {
		tool, _, _ := strings.Cut(cmd, " ")
		if slices.Contains(fixTools[lang.Name], tool) {
			return true
		}
		for _, tools := range fixTools {
			if slices.Contains(tools, tool) {
				return false
			}
		}
		return cmd != ""
	}
	whole := detect("")
	// kestiro init writes what it found into the settings. That is no choice of
	// a person.
	if test == "" && pc.TestCommand != whole.TestCommand && fits(pc.TestCommand) {
		test = pc.TestCommand
	}
	if build == "" && pc.BuildCommand != whole.BuildCommand && fits(pc.BuildCommand) {
		build = pc.BuildCommand
	}
	if own := lang.Plan.Root; own != "" { // it has a manifest of its own, in this folder
		if cmd := detect(own).BuildCommand; build == "" && fits(cmd) {
			build = "cd " + verify.ShellJoin([]string{own}) + " && exec " + cmd
		}
		return test, build
	}
	// The command of the whole repository also runs the tests of the packages
	// that use the changed one.
	if test == "" && (lang.Dir != "" || len(lang.Plan.Test) == 0) && fits(whole.TestCommand) {
		test = whole.TestCommand
	}
	if build == "" && fits(whole.BuildCommand) {
		build = whole.BuildCommand
	}
	return test, build
}
