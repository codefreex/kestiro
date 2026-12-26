// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// Completer sends one model request (a *router.Router).
type Completer interface {
	Complete(ctx context.Context, req router.Request) (*router.Result, error)
}

// MarkerPrefix starts the line a proof test prints when the flaw is
// present. The full marker carries a fresh random part for every test, and
// the test file must build it at run time from two pieces, so a compiler
// error that quotes the source can never look like a reproduced flaw.
const MarkerPrefix = "KESTIRO_PROOF:"

// ProofTest is a generated test that fails while a flaw exists.
type ProofTest struct {
	Path     string   `json:"path"`
	Command  []string `json:"command"`
	Language string   `json:"language,omitempty"`
	Nonce    string   `json:"nonce"`
	Content  string   `json:"-"`
}

// Marker is the text the test prints when the flaw is present.
func (p *ProofTest) Marker() string { return MarkerPrefix + p.Nonce }

// Goal says what a generated test must show.
type Goal string

const (
	// GoalReproduce: the test fails, printing the marker, while the flaw
	// exists, and passes once it is fixed (verify and regression tests).
	GoalReproduce Goal = "reproduce"
	// GoalReachability: the test calls the vulnerable dependency the way the
	// project does and fails, printing the marker, when the vulnerable
	// behaviour shows.
	GoalReachability Goal = "reachability"
)

// TestRequest asks the model for a proof test.
type TestRequest struct {
	Finding *findings.Finding
	// Root is the folder the context is read from.
	Root  string
	Goal  Goal
	Task  string // router task: verify or fix
	Model string // provider:model override
	Scope budget.Scope
	// Extra is more background (dependency facts, a root cause).
	Extra string
	// Previous and PreviousOutput ask for a repaired test when the last
	// one did not run.
	Previous       *ProofTest
	PreviousOutput string
	// Lang is the detected language.
	Lang Lang
}

// ModelUse records spend for reports.
type ModelUse struct {
	Models  []string `json:"models"`
	CostUSD float64  `json:"cost_usd"`
}

func (m *ModelUse) add(r *router.Result) {
	if r == nil {
		return
	}
	m.CostUSD += r.CostUSD
	ref := r.Provider + ":" + r.Model
	for _, x := range m.Models {
		if x == ref {
			return
		}
	}
	m.Models = append(m.Models, ref)
}

// Merge adds another record.
func (m *ModelUse) Merge(o ModelUse) {
	m.CostUSD += o.CostUSD
	for _, x := range o.Models {
		found := false
		for _, y := range m.Models {
			if x == y {
				found = true
			}
		}
		if !found {
			m.Models = append(m.Models, x)
		}
	}
}

// NewNonce returns 16 random hex characters.
func NewNonce() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

const testSystem = `You are the verification engineer inside Kestiro, a security tool. You write one small, self-contained automated test that proves whether a reported security flaw is real.

Rules:
- Write exactly one NEW test file in the project's own test framework and language, next to the code it tests when that is the convention.
- The test must FAIL while the flaw exists and PASS once the flaw is fixed. It asserts the safe behaviour.
- When the flaw is present, the failure message must contain the proof marker. Build the marker at run time by joining the two pieces given below (for example "PIECE1" + "PIECE2"); never write it as one literal string.
- No network access, no real secrets, no deleting or changing files outside a temporary folder, no long sleeps. The test must finish in under a minute.
- Only use the standard library and test tools the project already depends on.
- The command runs from the project folder (or from the package folder, when one is named below) in a Linux container with the network off. The project's packages are already installed. It must run only this test.
- When a compiler has to build the test first, the command may be ["sh", "-c", "gcc x_test.c -o /kestiro/home/x_test && /kestiro/home/x_test"]: known tools joined with &&, no other shell syntax.

Reply with JSON only, no prose:
{"path": "relative/path/to/new_test_file", "language": "go", "command": ["go", "test", "-run", "TestName", "./pkg/x/"], "content": "the full file"}`

var testShape = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["path","language","command","content"],"properties":{
"path":{"type":"string"},"language":{"type":"string"},"command":{"type":"array","minItems":1,"items":{"type":"string"}},"content":{"type":"string"}}}`)

// allowedRunners are the programs a proof test command may start.
var allowedRunners = map[string]bool{
	"go": true, "npm": true, "npx": true, "node": true, "pnpm": true, "yarn": true, "bun": true, "deno": true,
	"python": true, "python3": true, "pytest": true, "php": true, "phpunit": true, "vendor/bin/phpunit": true,
	"ruby": true, "bundle": true, "rspec": true, "rake": true, "cargo": true, "mvn": true, "gradle": true,
	"./gradlew": true, "./mvnw": true, "dotnet": true, "jest": true, "vitest": true, "mocha": true, "tsx": true,
	"uv": true, "poetry": true, "pipenv": true, "composer": true, "vendor/bin/pest": true, "pest": true, "java": true,
	"cmake": true, "ctest": true, "make": true, "gcc": true, "g++": true, "cc": true, "c++": true,
}

// GenerateProofTest asks the model for a proof test and checks its shape.
func GenerateProofTest(ctx context.Context, c Completer, r TestRequest) (*ProofTest, ModelUse, error) {
	var use ModelUse
	if c == nil {
		return nil, use, errors.New("no model is connected")
	}
	nonce := NewNonce()
	task := r.Task
	if task == "" {
		task = "verify"
	}
	var b strings.Builder
	b.WriteString(FindingBrief(r.Finding))
	switch r.Goal {
	case GoalReachability:
		b.WriteString("\nGoal: write a test that calls the vulnerable dependency the way this project uses it and shows the vulnerable behaviour described in the advisory. It must fail (printing the marker) while the installed version is vulnerable, and pass after an upgrade to a fixed version.\n")
	default:
		b.WriteString("\nGoal: write a test that fails (printing the marker) while this flaw exists and passes once it is fixed.\n")
	}
	if r.Extra != "" {
		b.WriteString("\n" + r.Extra + "\n")
	}
	if r.Lang.Name != "" && r.Lang.Name != "unknown" {
		b.WriteString("\nLanguage detected: " + r.Lang.Name + "\n")
		b.WriteString(r.Lang.hints())
	}
	b.WriteString("\nProof marker pieces: \"" + MarkerPrefix + "\" and \"" + nonce + "\"\n")
	b.WriteString("\n" + CodeContext(r.Root, r.Finding, 24000))
	if r.Previous != nil {
		b.WriteString("\nYour previous test did not run cleanly. Fix it (same goal, a new file is fine).\nPrevious path: " + r.Previous.Path +
			"\nPrevious command: " + strings.Join(r.Previous.Command, " ") + "\nPrevious content:\n" + clip(r.Previous.Content, 12000) +
			"\nOutput:\n" + clip(r.PreviousOutput, 6000) + "\n")
	}
	pt, res, err := Ask(ctx, c, router.Request{Task: task, Model: r.Model, System: testSystem, Answer: testShape, Scope: r.Scope, MaxTokens: 6000,
		Messages: []router.Message{{Role: router.RoleUser, Content: b.String()}}}, func(text string) (*ProofTest, error) {
		return ParseProofTest(text, nonce, r.Root)
	})
	use.add(res)
	if err == nil {
		pt.Command = r.Lang.InDir(pt.Command)
	}
	return pt, use, err
}

// Ask sends req and reads the answer with read. When the answer cannot be used,
// the model is told what is wrong with it and asked once more. The result holds
// the cost of both.
func Ask[T any](ctx context.Context, c Completer, req router.Request, read func(text string) (*T, error)) (*T, *router.Result, error) {
	res, err := c.Complete(ctx, req)
	if err != nil {
		return nil, res, err
	}
	v, bad := read(res.Text)
	if bad == nil {
		return v, res, nil
	}
	if ctx.Err() != nil {
		return nil, res, bad
	}
	req.Messages = slices.Clone(req.Messages)
	if said := strings.TrimSpace(res.Text); said != "" {
		req.Messages = append(req.Messages, router.Message{Role: router.RoleAssistant, Content: clip(said, 12000)})
		req.Messages = append(req.Messages, router.Message{Role: router.RoleUser, Content: "Your answer cannot be used: " + bad.Error() +
			". Send the whole answer again as one JSON object, complete and with that put right."})
	}
	again, err := c.Complete(ctx, req)
	if err != nil {
		return nil, res, fmt.Errorf("%w (asking once more did not work: %v)", bad, err)
	}
	again.CostUSD += res.CostUSD
	v, err = read(again.Text)
	return v, again, err
}

// ParseProofTest reads and checks the model's answer.
func ParseProofTest(text, nonce, root string) (*ProofTest, error) {
	raw, err := ExtractJSON(text)
	if err != nil {
		return nil, err
	}
	var a struct {
		Path     string   `json:"path"`
		Language string   `json:"language"`
		Command  []string `json:"command"`
		Content  string   `json:"content"`
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return nil, fmt.Errorf("the model's test was not valid JSON: %v", err)
	}
	p, err := SafeRel(a.Path)
	if err != nil {
		return nil, fmt.Errorf("the model's test path was refused: %v", err)
	}
	if root != "" {
		full, err := SafeJoin(root, p)
		if err != nil {
			return nil, fmt.Errorf("the model's test path was refused: %v", err)
		}
		if _, err := os.Stat(full); err == nil {
			return nil, fmt.Errorf("the model's test would overwrite %s; proof tests must be new files", p)
		}
	}
	if strings.TrimSpace(a.Content) == "" || len(a.Content) > 64<<10 {
		return nil, errors.New("the model's test file was empty or too large")
	}
	if strings.Contains(a.Content, MarkerPrefix+nonce) {
		return nil, errors.New("the model wrote the proof marker as one piece; a broken test could then look like a reproduced flaw")
	}
	if !strings.Contains(a.Content, nonce) {
		return nil, errors.New("the model's test never prints the proof marker")
	}
	if err := checkCommand(a.Command); err != nil {
		return nil, err
	}
	return &ProofTest{Path: p, Command: a.Command, Language: a.Language, Nonce: nonce, Content: a.Content}, nil
}

func checkCommand(cmd []string) error {
	if len(cmd) == 0 || len(cmd) > 32 {
		return errors.New("the model's test command was empty or too long")
	}
	if len(cmd) == 3 && cmd[0] == "sh" && cmd[1] == "-c" {
		return checkBuildLine(cmd[2])
	}
	if !allowedRunners[cmd[0]] && !allowedRunners[path.Base(cmd[0])] {
		return fmt.Errorf("the model's test command starts %q, which is not a test runner Kestiro knows", cmd[0])
	}
	for _, a := range cmd {
		if strings.ContainsAny(a, "\n\r\x00") || len(a) > 512 {
			return errors.New("the model's test command has an invalid argument")
		}
	}
	return nil
}

// checkBuildLine allows a compile-and-run line: known tools, or the program
// they built, joined with &&. No other shell syntax is accepted.
func checkBuildLine(line string) error {
	if len(line) > 1024 || strings.ContainsAny(strings.ReplaceAll(line, "&&", ""), "&;|<>`$(){}\\\n\r\x00") {
		return errors.New("the model's test command uses shell syntax that is not allowed")
	}
	for _, part := range strings.Split(line, "&&") {
		f := strings.Fields(part)
		if len(f) == 0 {
			return errors.New("the model's test command has an empty part")
		}
		if !allowedRunners[f[0]] && f[0] != "cd" && !strings.HasPrefix(f[0], "./") && !strings.HasPrefix(f[0], "/kestiro/home/") {
			return fmt.Errorf("the model's test command starts %q, which is not a test runner Kestiro knows", f[0])
		}
	}
	return nil
}

// TestRun is the result of running a proof test.
type TestRun struct {
	Result     sandbox.Result `json:"-"`
	ExitCode   int            `json:"exit_code"`
	MarkerSeen bool           `json:"marker_seen"`
	TimedOut   bool           `json:"timed_out"`
	// NoTests is set when the runner succeeded without running any test.
	NoTests bool   `json:"no_tests,omitempty"`
	Output  string `json:"-"`
}

// Reproduced: the test failed and printed the marker.
func (t *TestRun) Reproduced() bool { return t.ExitCode != 0 && t.MarkerSeen && !t.TimedOut }

// Clean: the test ran and passed without the marker.
func (t *TestRun) Clean() bool { return t.ExitCode == 0 && !t.MarkerSeen && !t.TimedOut && !t.NoTests }

var (
	ansiCodes = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
	// ranNothing are the words of test runners that ran no test and still
	// exit with 0; ranTests are their words for one test or more.
	ranNothing = regexp.MustCompile(`(?mi)no test matches the given testcase filter|no test is available in|no tests? (?:files? )?(?:found|to run|executed)|\[no test files\]` +
		`|^ran 0 tests in|^\s*0 passing\b|^\W*tests 0\s*$|task \S*test NO-SOURCE|^running 0 tests|^\s*0 (?:examples|runs|tests), 0 |no tests were found`)
	ranTests = regexp.MustCompile(`(?mi)\b[1-9]\d* (?:passed|failed|passing|failing)\b|^ok\s+\S+\s+(?:\(cached\)|[\d.]+s)(?:\s+coverage: \S+ of statements)?\s*$` +
		`|\bran [1-9]\d* tests? in|^\W*tests [1-9]\d*\s*$|tests run: [1-9]|^running [1-9]\d* tests?|^ok \([1-9]\d* tests?|tests: [1-9]\d*, assertions` +
		`|\b[1-9]\d* (?:examples?|runs?|tests?), \d+ |tests failed out of [1-9]`)
	ranDotnet = regexp.MustCompile(`(?mi)^\s*(?:passed|failed)!\s+-|total tests: [1-9]|\btotal: [1-9]`)
)

// NoTestsRan says that a command that ended well ran no test at all, for
// example because a filter matched nothing. Such a run proves nothing.
func NoTestsRan(cmd []string, r sandbox.Result) bool {
	if r.ExitCode != 0 {
		return false
	}
	out := ansiCodes.ReplaceAllString(string(r.Stdout)+"\n"+string(r.Stderr), "")
	if line := strings.Join(cmd, " "); strings.Contains(line, "dotnet test") {
		return !ranDotnet.MatchString(out) // it says nothing for a project without tests
	}
	return ranNothing.MatchString(out) && !ranTests.MatchString(out)
}

// WriteTest writes the test file into dir.
func WriteTest(dir string, pt *ProofTest) error {
	full, err := SafeJoin(dir, pt.Path)
	if err != nil {
		return fmt.Errorf("write proof test: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return fmt.Errorf("write proof test: %w", err)
	}
	return os.WriteFile(full, []byte(pt.Content), 0o600)
}

// RunProofTest writes pt into dir (a workspace) and runs it in the sandbox.
func (s *Sandbox) RunProofTest(ctx context.Context, purpose sandbox.Purpose, dir string, pt *ProofTest, lang Lang, network bool) (*TestRun, error) {
	if err := WriteTest(dir, pt); err != nil {
		return nil, err
	}
	res, err := s.Run(ctx, RunSpec{Purpose: purpose, Dir: dir, Cmd: pt.Command, Lang: lang, Network: network})
	if err != nil {
		return nil, err
	}
	return testRun(pt.Command, pt.Marker(), res), nil
}

// testRun reads what the run of a test says.
func testRun(cmd []string, marker string, res sandbox.Result) *TestRun {
	all := string(res.Stdout) + "\n" + string(res.Stderr)
	return &TestRun{Result: res, ExitCode: res.ExitCode, TimedOut: res.TimedOut, MarkerSeen: strings.Contains(all, marker), NoTests: NoTestsRan(cmd, res), Output: Output(res, 32<<10)}
}

// ExtractJSON finds the JSON object in a model answer (tolerating code
// fences and prose around it).
func ExtractJSON(text string) (string, error) {
	t := strings.TrimSpace(text)
	if i := strings.Index(t, "```"); i >= 0 {
		rest := t[i+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if j := strings.LastIndex(rest, "```"); j >= 0 {
			cand := strings.TrimSpace(rest[:j])
			if strings.HasPrefix(cand, "{") && json.Valid([]byte(cand)) {
				return cand, nil
			}
		}
	}
	start := strings.IndexByte(t, '{')
	end := strings.LastIndexByte(t, '}')
	if start < 0 || end <= start {
		return "", errors.New("the model's answer held no JSON object")
	}
	cand := t[start : end+1]
	if !json.Valid([]byte(cand)) {
		return "", errors.New("the model's answer held malformed JSON")
	}
	return cand, nil
}

// FindingBrief describes a finding for a prompt.
func FindingBrief(f *findings.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Finding %s: %s\n", f.ID, f.Title)
	fmt.Fprintf(&b, "Kind: %s. Rule: %s. Severity: %s.", f.Kind, f.RuleID, f.Severity)
	if f.CWE != "" {
		fmt.Fprintf(&b, " Weakness: %s.", f.CWE)
	}
	b.WriteString("\n")
	if f.Location.File != "" {
		fmt.Fprintf(&b, "Location: %s line %d", f.Location.File, f.Location.StartLine)
		if f.Location.EndLine > f.Location.StartLine {
			fmt.Fprintf(&b, "-%d", f.Location.EndLine)
		}
		b.WriteString("\n")
	}
	if f.Description != "" {
		b.WriteString("Description: " + clip(f.Description, 3000) + "\n")
	}
	if f.Remediation != "" {
		b.WriteString("Suggested remediation: " + clip(f.Remediation, 1500) + "\n")
	}
	if f.Source != "" && f.Source != findings.SystemActor {
		b.WriteString("Reported by: " + f.Source + "\n")
	}
	return b.String()
}

var funcDecl = regexp.MustCompile(`(?:func\s+(?:\([^)]*\)\s*)?|def\s+|function\s+|fn\s+|(?:public|private|protected|static|async)\s+(?:[\w<>\[\],\s]+\s+)?)([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

// CodeContext gathers what a model needs to reason about a finding: the
// code around it with line numbers, the enclosing function and where it is
// called from, the existing tests nearby and the project's manifests.
func CodeContext(root string, f *findings.Finding, maxChars int) string {
	var b strings.Builder
	if f.Location.File == "" || root == "" {
		return ""
	}
	full, err := SafeJoin(root, f.Location.File)
	if err != nil {
		b.WriteString("(the file " + f.Location.File + " is outside the project or behind a link, so it was not read)\n")
		return b.String()
	}
	data, err := os.ReadFile(full)
	if err != nil {
		b.WriteString("(the file " + f.Location.File + " could not be read)\n")
		return b.String()
	}
	lines := strings.Split(string(data), "\n")
	line := f.Location.StartLine
	if line < 1 {
		line = 1
	}
	if line > len(lines) {
		// The file became shorter since the scan.
		fmt.Fprintf(&b, "(the file changed since the finding was recorded: line %d is gone)\n", line)
		line = len(lines)
	}
	from, to := line-60, line+60
	if f.Location.EndLine > line {
		to = f.Location.EndLine + 60
	}
	if from < 1 {
		from = 1
	}
	if to > len(lines) {
		to = len(lines)
	}
	fmt.Fprintf(&b, "File %s (lines %d-%d of %d):\n", f.Location.File, from, to, len(lines))
	for i := from; i <= to; i++ {
		mark := "  "
		if i >= line && i <= max(line, f.Location.EndLine) {
			mark = "> "
		}
		fmt.Fprintf(&b, "%s%5d  %s\n", mark, i, strings.TrimRight(lines[i-1], "\r"))
	}
	// Enclosing function and its callers: a light code graph.
	fn := ""
	for i := line; i >= 1 && i > line-200; i-- {
		if m := funcDecl.FindStringSubmatch(lines[i-1]); m != nil && !isKeyword(m[1]) {
			fn = m[1]
			break
		}
	}
	if fn != "" {
		refs := findCallers(root, f.Location.File, fn, 12)
		if len(refs) > 0 {
			b.WriteString("\nThe flagged code is inside " + fn + ", which is called from:\n")
			for _, r := range refs {
				b.WriteString("  " + r + "\n")
			}
		} else {
			b.WriteString("\nThe flagged code is inside " + fn + " (no callers found in the project).\n")
		}
	}
	dir := filepath.Dir(full)
	if ents, err := os.ReadDir(dir); err == nil {
		var tests []string
		for _, e := range ents {
			n := strings.ToLower(e.Name())
			if !e.IsDir() && (strings.Contains(n, "_test.") || strings.Contains(n, ".test.") || strings.Contains(n, ".spec.") || strings.HasPrefix(n, "test_")) {
				tests = append(tests, e.Name())
			}
		}
		if len(tests) > 0 {
			sort.Strings(tests)
			if len(tests) > 20 {
				tests = tests[:20]
			}
			b.WriteString("\nExisting tests in the same folder: " + strings.Join(tests, ", ") + "\n")
		}
	}
	b.WriteString(manifestHints(root))
	s := b.String()
	if maxChars > 0 && len(s) > maxChars {
		s = s[:maxChars] + "\n(cut)\n"
	}
	return s
}

func isKeyword(s string) bool {
	switch s {
	case "if", "for", "while", "switch", "catch", "return", "function", "func", "new", "await":
		return true
	}
	return false
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, ".venv": true,
	"venv": true, "__pycache__": true, "target": true, ".next": true, ".kestiro": true}

func findCallers(root, self, fn string, limit int) []string {
	re, err := regexp.Compile(`\b` + regexp.QuoteMeta(fn) + `\s*\(`)
	if err != nil {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(self))
	var out []string
	files := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if len(out) >= limit || files > 3000 {
			return fs.SkipAll
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.ToLower(filepath.Ext(p)) != ext {
			return nil
		}
		files++
		st, err := d.Info()
		if err != nil || st.Size() > 1<<20 {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		for i, l := range strings.Split(string(data), "\n") {
			if !re.MatchString(l) {
				continue
			}
			// Skip the definition itself, but keep one-line callers.
			if m := funcDecl.FindStringSubmatch(l); m != nil && m[1] == fn {
				continue
			}
			out = append(out, rel+":"+strconv.Itoa(i+1)+": "+clip(strings.TrimSpace(l), 160))
			if len(out) >= limit {
				break
			}
		}
		return nil
	})
	return out
}

func manifestHints(root string) string {
	var b strings.Builder
	if s := read(root, "go.mod"); s != "" {
		lines := strings.Split(s, "\n")
		if len(lines) > 12 {
			lines = lines[:12]
		}
		b.WriteString("\ngo.mod:\n" + strings.Join(lines, "\n") + "\n")
	}
	if s := read(root, "package.json"); s != "" {
		var pj struct {
			Name            string            `json:"name"`
			Type            string            `json:"type"`
			Scripts         map[string]string `json:"scripts"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal([]byte(s), &pj) == nil {
			fmt.Fprintf(&b, "\npackage.json: name %q, type %q, test script %q", pj.Name, pj.Type, pj.Scripts["test"])
			var dev []string
			for k := range pj.DevDependencies {
				dev = append(dev, k)
			}
			sort.Strings(dev)
			if len(dev) > 25 {
				dev = dev[:25]
			}
			if len(dev) > 0 {
				b.WriteString(", dev tools: " + strings.Join(dev, ", "))
			}
			b.WriteString("\n")
		}
	}
	for _, m := range []string{"pyproject.toml", "requirements.txt", "composer.json", "Gemfile", "Cargo.toml"} {
		if s := read(root, m); s != "" {
			b.WriteString("\n" + m + ":\n" + clip(s, 1200) + "\n")
		}
	}
	return b.String()
}
