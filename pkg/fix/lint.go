// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

// Linter states.
const (
	LintPassed  = "passed"
	LintFailed  = "failed"
	LintMissing = "not_installed"
)

// LintResult is one of the project's own linters or formatters on one version
// of the code (FIX-004).
type LintResult struct {
	Tool    string `json:"tool"`
	Command string `json:"command"`
	State   string `json:"state"`
	// Formatted is true when the project's formatter put the change into the
	// project's style first.
	Formatted bool `json:"formatted,omitempty"`
	// New are the first problems that the unchanged code did not have.
	New []string `json:"new,omitempty"`
}

// linter is a tool the project is set up for.
type linter struct {
	name string
	// need says whether the tool is installed ("" when check says so itself).
	need  string
	check string
	// fix puts the named files in order ("" when the tool cannot).
	fix string
	// exts are the files the fix is for.
	exts []string
}

func (l linter) handles(files []string) (out []string) {
	for _, f := range files {
		if slices.Contains(l.exts, strings.ToLower(path.Ext(f))) {
			out = append(out, f)
		}
	}
	return out
}

func have(cmd string) string { return "command -v " + cmd + " >/dev/null 2>&1" }

// linters finds the linters and formatters a project is set up for: tools it
// has settings for, its own lint script, and what comes with the language.
// Commands run in dir, the folder of the package.
func linters(root string, l verify.Lang) []linter {
	dir := filepath.Join(root, filepath.FromSlash(l.Dir))
	top := filepath.Join(root, filepath.FromSlash(l.Plan.Root))
	read := func(name string) string {
		for _, d := range []string{dir, top, root} {
			if st, err := os.Stat(filepath.Join(d, name)); err == nil && st.Mode().IsRegular() && st.Size() < 2<<20 {
				b, _ := os.ReadFile(filepath.Join(d, name))
				return string(b) + "\n"
			}
		}
		return ""
	}
	has := func(names ...string) bool {
		for _, n := range names {
			for _, d := range []string{dir, top, root} {
				if m, _ := filepath.Glob(filepath.Join(d, n)); len(m) > 0 {
					return true
				}
			}
		}
		return false
	}
	var out []linter
	add := func(l linter) { out = append(out, l) }
	switch l.Name {
	case "javascript":
		var pkg struct {
			Scripts      map[string]string `json:"scripts"`
			ESLintConfig json.RawMessage   `json:"eslintConfig"`
			Prettier     json.RawMessage   `json:"prettier"`
		}
		_ = json.Unmarshal([]byte(read("package.json")), &pkg)
		code := []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte"}
		eslint := pkg.ESLintConfig != nil || has("eslint.config.*", ".eslintrc", ".eslintrc.*")
		runner := map[string]string{"pnpm": "pnpm", "yarn": "yarn", "bun": "bun"}[l.Plan.Manager]
		if runner == "" {
			runner = "npm"
		}
		script := func(name string) bool {
			s := pkg.Scripts[name]
			return s != "" && !strings.Contains(s, "--fix") && !strings.Contains(s, "--write")
		}
		switch {
		case script("lint"):
			li := linter{name: "lint script", check: runner + " run lint"}
			if eslint {
				li.name, li.fix, li.exts = "ESLint", "eslint --fix", code
			}
			add(li)
		case eslint:
			add(linter{name: "ESLint", need: have("eslint"), check: "eslint .", fix: "eslint --fix", exts: code})
		}
		if has("biome.json", "biome.jsonc") {
			add(linter{name: "Biome", need: have("biome"), check: "biome check .", fix: "biome format --write", exts: append(code, ".json", ".css")})
		}
		if pkg.Prettier != nil || has(".prettierrc", ".prettierrc.*", "prettier.config.*") {
			add(linter{name: "Prettier", need: have("prettier"), check: "prettier --check --log-level warn .", fix: "prettier --write --log-level warn",
				exts: append(code, ".json", ".css", ".scss", ".html", ".md", ".yml", ".yaml")})
		}
		for _, n := range []string{"typecheck", "type-check"} {
			if script(n) {
				add(linter{name: "type check", check: runner + " run " + n})
				break
			}
		}
	case "python":
		pp := read("pyproject.toml")
		tool := func(name string) bool {
			return regexp.MustCompile(`(?m)^\[tool\.` + name + `(?:\.[^\]]*)?\]`).MatchString(pp)
		}
		py := func(m string) string {
			return "{ " + have(m) + " || python -m " + m + " --version >/dev/null 2>&1; }"
		}
		run := func(m, args string) string {
			return "{ if " + have(m) + "; then " + m + " " + args + "; else python -m " + m + " " + args + "; fi; }"
		}
		if tool("ruff") || has("ruff.toml", ".ruff.toml") {
			add(linter{name: "Ruff", need: py("ruff"), check: run("ruff", "check --no-cache .")})
			if tool(`ruff\.format`) {
				add(linter{name: "Ruff format", need: py("ruff"), check: run("ruff", "format --no-cache --check ."), fix: "python -m ruff format --no-cache", exts: []string{".py"}})
			}
		}
		if tool("black") {
			add(linter{name: "Black", need: py("black"), check: run("black", "--check --quiet ."), fix: "python -m black --quiet", exts: []string{".py"}})
		}
		if tool("isort") {
			add(linter{name: "isort", need: py("isort"), check: run("isort", "--check-only --quiet ."), fix: "python -m isort --quiet", exts: []string{".py"}})
		}
		if has(".flake8") || strings.Contains(read("setup.cfg"), "[flake8]") || strings.Contains(read("tox.ini"), "[flake8]") {
			add(linter{name: "Flake8", need: py("flake8"), check: run("flake8", "")})
		}
		if (tool("mypy") || has("mypy.ini", ".mypy.ini")) && regexp.MustCompile(`(?m)^\s*(?:files|packages|modules)\s*=`).MatchString(pp+read("mypy.ini")+read(".mypy.ini")) {
			add(linter{name: "mypy", need: py("mypy"), check: run("mypy", "--cache-dir=/dev/null")})
		}
	case "go":
		add(linter{name: "gofmt", need: have("gofmt"), check: `bad=$(gofmt -l . | grep -v -e '^vendor/' -e '/testdata/' -e '^testdata/'); [ -z "$bad" ] || { echo "$bad"; false; }`,
			fix: "gofmt -w", exts: []string{".go"}})
		add(linter{name: "go vet", need: have("go"), check: "go vet ./..."})
		if has(".golangci.yml", ".golangci.yaml", ".golangci.toml", ".golangci.json") {
			add(linter{name: "golangci-lint", need: have("golangci-lint"), check: "golangci-lint run ./..."})
		}
	case "rust":
		add(linter{name: "rustfmt", need: "cargo fmt --version >/dev/null 2>&1", check: "cargo fmt --all --check", fix: "rustfmt", exts: []string{".rs"}})
		if has("clippy.toml", ".clippy.toml") || regexp.MustCompile(`(?m)^\[(?:workspace\.)?lints\.clippy\]`).MatchString(read("Cargo.toml")) {
			add(linter{name: "Clippy", need: "cargo clippy --version >/dev/null 2>&1", check: "cargo clippy --offline --quiet"})
		}
	case "php":
		if has("phpcs.xml", "phpcs.xml.dist", ".phpcs.xml", ".phpcs.xml.dist") {
			add(linter{name: "PHP_CodeSniffer", need: "[ -x vendor/bin/phpcs ]", check: "vendor/bin/phpcs -q", fix: "vendor/bin/phpcbf -q", exts: []string{".php"}})
		}
		if has(".php-cs-fixer.php", ".php-cs-fixer.dist.php") {
			add(linter{name: "PHP CS Fixer", need: "[ -x vendor/bin/php-cs-fixer ]", check: "vendor/bin/php-cs-fixer fix --dry-run --using-cache=no",
				fix: "vendor/bin/php-cs-fixer fix --using-cache=no --path-mode=intersection --", exts: []string{".php"}})
		}
		if has("pint.json") {
			add(linter{name: "Laravel Pint", need: "[ -x vendor/bin/pint ]", check: "vendor/bin/pint --test", fix: "vendor/bin/pint", exts: []string{".php"}})
		}
		if has("phpstan.neon", "phpstan.neon.dist", "phpstan.dist.neon") {
			add(linter{name: "PHPStan", need: "[ -x vendor/bin/phpstan ]", check: "vendor/bin/phpstan analyse --no-progress --memory-limit=1G"})
		}
	case "ruby":
		if has(".rubocop.yml") && strings.Contains(read("Gemfile.lock"), " rubocop ") {
			add(linter{name: "RuboCop", need: have("bundle"), check: "bundle exec rubocop --cache false --format simple", fix: "bundle exec rubocop --cache false --fix-layout --format quiet", exts: []string{".rb"}})
		}
	case "dotnet":
		if has(".editorconfig") {
			add(linter{name: "dotnet format", need: have("dotnet"), check: "dotnet format whitespace --folder --verify-no-changes", fix: "dotnet format whitespace --folder --include", exts: []string{".cs"}})
		}
	case "java", "kotlin":
		if l.Plan.Manager == "gradle" {
			build := read("build.gradle") + read("build.gradle.kts")
			g := "gradle"
			if runtime.GOOS == "windows" && has("gradlew.bat") {
				g = "gradlew.bat"
			} else if has("gradlew") {
				g = "sh ./gradlew"
			}
			if strings.Contains(build, "spotless") {
				add(linter{name: "Spotless", check: g + " --offline -q spotlessCheck"})
			}
			if strings.Contains(build, "ktlint") {
				add(linter{name: "ktlint", check: g + " --offline -q ktlintCheck"})
			}
			if strings.Contains(build, "checkstyle") {
				add(linter{name: "Checkstyle", check: g + " --offline -q checkstyleMain"})
			}
		} else if pom := read("pom.xml"); pom != "" {
			if strings.Contains(pom, "spotless-maven-plugin") {
				add(linter{name: "Spotless", check: "mvn -o -q spotless:check"})
			}
			if strings.Contains(pom, "maven-checkstyle-plugin") {
				add(linter{name: "Checkstyle", check: "mvn -o -q checkstyle:check"})
			}
		}
	}
	return out
}

// lintStart goes to the package and finds its tools.
func lintStart(l verify.Lang) string {
	s := "top=$PWD\n"
	if l.Dir != "" {
		s += "cd " + verify.ShellJoin([]string{l.Dir}) + " || exit 1\n"
	}
	// Tools that npm installed, here and at the top of a workspace.
	return s + `PATH="$PWD/node_modules/.bin:$top/node_modules/.bin:$top/vendor/bin:$PATH"; export PATH` + "\n"
}

func inTop(file string) string { return `"$top"/` + verify.ShellJoin([]string{file}) }

// styleScript asks every tool that puts files in order about each file: it
// prints the ones that the tool leaves as they are.
func styleScript(ls []linter, l verify.Lang, sep string, files []string) string {
	var b strings.Builder
	b.WriteString(lintStart(l))
	const was = `"$top/.kestiro-was"`
	for i, li := range ls {
		mine := li.handles(files)
		if len(mine) == 0 || li.fix == "" {
			continue
		}
		if li.need != "" {
			fmt.Fprintf(&b, "if %s; then\n", li.need)
		}
		for _, f := range mine {
			q := inTop(f)
			fmt.Fprintf(&b, "  if cp %s %s; then ( %s %s ) >/dev/null 2>&1; cmp -s %s %s && printf '\\n%%s own %%s %%s\\n' %s %d %s; cp %s %s; fi\n",
				q, was, li.fix, q, was, q, sep, i, verify.ShellJoin([]string{f}), was, q)
		}
		if li.need != "" {
			b.WriteString("fi\n")
		}
	}
	b.WriteString("true\n")
	return b.String()
}

// lintScript runs the linters one after another and prints, for each, its
// output and its exit code after a separator nobody can guess. files, when
// given, are put in order first by every tool that may touch them, and their
// content is printed at the end.
func lintScript(ls []linter, l verify.Lang, sep string, files []string, may func(tool int, file string) bool) string {
	var b strings.Builder
	b.WriteString(lintStart(l))
	for i, li := range ls {
		need := li.need
		if need == "" {
			need = "true"
		}
		fmt.Fprintf(&b, "printf '\\n%%s %%s\\n' %s %d\n", sep, i)
		fmt.Fprintf(&b, "if %s; then\n", need)
		var rel []string
		for _, f := range li.handles(files) {
			if li.fix != "" && may(i, f) {
				rel = append(rel, inTop(f))
			}
		}
		if len(rel) > 0 {
			fmt.Fprintf(&b, "  ( %s %s ) >/dev/null 2>&1\n", li.fix, strings.Join(rel, " "))
		}
		fmt.Fprintf(&b, "  ( %s ) 2>&1; c=$?\nelse c=127; fi\n", li.check)
		fmt.Fprintf(&b, "printf '\\n%%s exit %%s\\n' %s $c\n", sep)
	}
	for _, f := range files {
		q := inTop(f)
		fmt.Fprintf(&b, "printf '\\n%%s file\\n' %s; [ ! -f %s ] || cat %s\n", sep, q, q)
	}
	fmt.Fprintf(&b, "printf '\\n%%s end\\n' %s\n", sep)
	return b.String()
}

type lintRun struct {
	exit int
	out  string
}

// inLint runs one of the scripts above on a copy of dir.
func (e *engine) inLint(ctx context.Context, dir, script string) (sandbox.Result, error) {
	r, err := e.o.Sandbox.Run(ctx, verify.RunSpec{Purpose: sandbox.PurposeFix, Dir: dir, Cmd: []string{"sh", "-c", script},
		Lang: e.lang, Network: e.network, OutputLimit: 16 << 20})
	if err == nil {
		err = ctx.Err()
	}
	return r, err
}

// inStyle finds out which of these files each tool left as they were before
// the fix. Only those are put in order after it: a file that was never in the
// project's style would be rewritten from top to bottom, and nobody asked for
// that. When it cannot be found out, the files stay as they are.
func (e *engine) inStyle(ctx context.Context, files []string) error {
	var ask []string
	for _, f := range files {
		full, err := verify.SafeJoin(e.base.Dir, f)
		if err != nil {
			continue
		}
		if st, err := os.Stat(full); err != nil || !st.Mode().IsRegular() || e.asked[f] {
			continue
		}
		if slices.ContainsFunc(e.linters, func(l linter) bool { return l.fix != "" && len(l.handles([]string{f})) > 0 }) {
			ask = append(ask, f)
		}
	}
	if len(ask) == 0 {
		return nil
	}
	sep := "-----KESTIRO-STYLE-" + verify.NewNonce() + "-----"
	r, err := e.inLint(ctx, e.base.Dir, styleScript(e.linters, e.lang, sep, ask))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e.asked == nil {
		e.asked, e.styled = map[string]bool{}, map[string]bool{}
	}
	for _, f := range ask {
		e.asked[f] = true
	}
	if err != nil {
		return nil //nolint:nilerr // the linters run next and say why they cannot
	}
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		if own, ok := strings.CutPrefix(l, sep+" own "); ok {
			e.styled[own] = true
		}
	}
	return nil
}

// mayFormat reports whether a tool may put a file in order: one that the fix
// adds, or one that was in order before.
func (e *engine) mayFormat(tool int, file string) bool {
	return !e.asked[file] || e.styled[strconv.Itoa(tool)+" "+file]
}

// runLinters runs the linters on dir. files are put in order first and
// returned with their new content.
func (e *engine) runLinters(ctx context.Context, dir string, ls []linter, files []string) ([]lintRun, map[string]string, error) {
	sep := "-----KESTIRO-LINT-" + verify.NewNonce() + "-----"
	r, err := e.inLint(ctx, dir, lintScript(ls, e.lang, sep, files, e.mayFormat))
	if err != nil {
		return nil, nil, err
	}
	if r.Truncated || r.TimedOut {
		return nil, nil, nil
	}
	return parseLint(string(r.Stdout), sep, len(ls), files)
}

func parseLint(out, sep string, n int, files []string) ([]lintRun, map[string]string, error) {
	runs := make([]lintRun, n)
	for i := range runs {
		runs[i].exit = -1 // it did not get here
	}
	parts := strings.Split(out, "\n"+sep+" ")
	at, file := -1, 0
	content := map[string]string{}
	for _, p := range parts[1:] {
		head, rest, _ := strings.Cut(p, "\n")
		switch {
		case head == "file":
			if file < len(files) {
				content[files[file]] = rest
			}
			file++
		case strings.HasPrefix(head, "exit "):
			if at >= 0 && at < n {
				runs[at].exit, _ = strconv.Atoi(strings.TrimPrefix(head, "exit "))
			}
		default:
			if i, err := strconv.Atoi(head); err == nil && i < n {
				at = i
				runs[i].out = rest
			}
		}
	}
	return runs, content, nil
}

func lintState(r lintRun) string {
	switch {
	case r.exit == 0:
		return LintPassed
	case r.exit == 127 || r.exit < 0:
		return LintMissing
	}
	return LintFailed
}

// lintBaseline runs the project's linters on the unchanged code.
func (e *engine) lintBaseline(ctx context.Context) error {
	e.linters = linters(e.base.Dir, e.lang)
	if len(e.linters) == 0 {
		return nil
	}
	var saved []string
	if e.load(ctx, "linters", &saved) && len(saved) == len(e.linters) {
		for i, out := range saved {
			state, text, _ := strings.Cut(out, "\n")
			e.res.LintersBefore = append(e.res.LintersBefore, LintResult{Tool: e.linters[i].name, Command: e.linters[i].check, State: state})
			e.lintOut = append(e.lintOut, text)
		}
		return nil
	}
	names := make([]string, len(e.linters))
	for i, l := range e.linters {
		names[i] = l.name
	}
	done := e.step(StepLinters, 0, "Running your linters on the unchanged code: "+strings.Join(names, ", "))
	runs, _, err := e.runLinters(ctx, e.base.Dir, e.linters, nil)
	if err != nil {
		done(StepFailed, shortErr(err), nil)
		return err
	}
	if runs == nil {
		done(StepSkipped, "They took too long or printed too much, so they are left out", nil)
		e.linters = nil
		return nil
	}
	var keep, detail []string
	for i, r := range runs {
		st := lintState(r)
		e.res.LintersBefore = append(e.res.LintersBefore, LintResult{Tool: names[i], Command: e.linters[i].check, State: st})
		out := clipText(r.out, 200_000)
		e.lintOut = append(e.lintOut, out)
		keep = append(keep, st+"\n"+out)
		detail = append(detail, names[i]+" "+map[string]string{LintPassed: "passes", LintFailed: "already reports problems", LintMissing: "is not installed"}[st])
	}
	e.save(ctx, "linters", keep)
	done(StepDone, strings.Join(detail, "; "), nil)
	return nil
}

// lintCandidate keeps the changed files in the project's style and runs its
// linters again. A linter that was clean before has to be clean now; for one
// that was not, only new problems count.
func (e *engine) lintCandidate(ctx context.Context, dir string, files []string, c *Candidate) error {
	if len(e.linters) == 0 || len(files) == 0 {
		return nil
	}
	done := e.step(StepLinters, c.N, fmt.Sprintf("Running your linters on candidate %d", c.N))
	if err := e.inStyle(ctx, files); err != nil {
		done(StepFailed, "stopped", nil)
		return err
	}
	runs, content, err := e.runLinters(ctx, dir, e.linters, files)
	if ctx.Err() != nil {
		done(StepFailed, "stopped", nil)
		return ctx.Err()
	}
	if err != nil {
		// Often a package that cannot be installed. The build and the tests
		// come next and say what that means for this candidate.
		done(StepSkipped, "They could not run: "+shortErr(err), nil)
		return nil
	}
	if runs == nil {
		done(StepSkipped, "They took too long or printed too much", nil)
		return nil
	}
	var formatted []string
	for _, f := range files {
		now, ok := content[f]
		if !ok {
			continue
		}
		full, err := verify.SafeJoin(dir, f)
		if err != nil {
			continue
		}
		st, err := os.Stat(full)
		if err != nil {
			continue
		}
		old, err := os.ReadFile(full)
		if err != nil || string(old) == now || now == "" {
			continue
		}
		if err := os.WriteFile(full, []byte(now), st.Mode().Perm()); err != nil {
			return fmt.Errorf("write formatted file: %w", err)
		}
		formatted = append(formatted, f)
	}
	var bad []string
	for i, r := range runs {
		res := LintResult{Tool: e.linters[i].name, Command: e.linters[i].check, State: lintState(r), Formatted: e.linters[i].fix != "" &&
			slices.ContainsFunc(e.linters[i].handles(formatted), func(f string) bool { return e.mayFormat(i, f) })}
		if res.State == LintFailed {
			res.New = newProblems(e.lintOut[i], r.out)
			if e.res.LintersBefore[i].State == LintFailed && len(res.New) == 0 {
				res.State = LintPassed // nothing that was not there before
			} else {
				bad = append(bad, res.Tool)
			}
		}
		c.Linters = append(c.Linters, res)
	}
	if len(bad) > 0 {
		done(StepFailed, strings.Join(bad, ", ")+" reports a new problem", nil)
	} else {
		done(StepDone, "", nil)
	}
	return nil
}

var digits = regexp.MustCompile(`\d+`)

// newProblems are the lines a linter did not print before. Numbers are left
// out of the comparison, because a change moves the lines below it.
func newProblems(before, after string) []string {
	norm := func(l string) string {
		return digits.ReplaceAllString(strings.TrimSpace(ansi.ReplaceAllString(l, "")), "#")
	}
	was := map[string]int{}
	for _, l := range strings.Split(before, "\n") {
		was[norm(l)]++
	}
	var out []string
	for _, l := range strings.Split(after, "\n") {
		n := norm(l)
		if n == "" {
			continue
		}
		if was[n] > 0 {
			was[n]--
			continue
		}
		if len(out) < 5 {
			out = append(out, clipText(redact.String(strings.TrimSpace(ansi.ReplaceAllString(l, ""))), 200))
		}
	}
	return out
}

// LintClean reports whether every linter that ran is content.
func (c *Candidate) LintClean() bool {
	for _, l := range c.Linters {
		if l.State == LintFailed {
			return false
		}
	}
	return true
}
