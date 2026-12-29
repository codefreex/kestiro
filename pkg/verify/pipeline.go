// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
)

// MethodScript runs a pipeline's own script with a text that somebody outside
// the project could write, and looks whether a command in that text runs.
const MethodScript = "pipeline script with a stranger's text"

// The images a pipeline script is tried in.
const (
	shellImage = "debian:bookworm-slim"
	nodeImage  = "node:22"
)

// NeedsModel says whether checking f needs an AI model.
func NeedsModel(f *findings.Finding) bool {
	return !scan.RunnableCIRule(f.RuleID)
}

// outsiderTexts are texts that run a command which prints the marker, in the
// places a value can stand in a script. The marker is never in the text as one
// piece, so a script that only prints the text does not print the marker.
func outsiderTexts(s scan.OutsiderScript, nonce string) []string {
	if s.Shell == "javascript" {
		run := `console.log("KESTIRO_PROOF"+String.fromCharCode(58)+"` + nonce + `")`
		return []string{`"+(` + run + `)+"`, `'+(` + run + `)+'`, `${` + run + `}`}
	}
	run := "printf %s%s " + MarkerPrefix + " " + nonce + " >&2"
	if s.Ref() { // a branch name has no space, colon or backslash
		run = "printf${IFS}%s%s%s${IFS}KESTIRO_PROOF${IFS}$(printf${IFS}Og==|base64${IFS}-d)${IFS}" + nonce + "${IFS}>&2"
	}
	out := []string{"$(" + run + ")", "';" + run + ";'", ";" + run + ";"}
	if !s.OneLine() {
		out = append(out, "\n"+run+"\n")
	}
	return out
}

// verifyPipeline runs the script of a pipeline finding. It returns nil when
// the finding has none.
func (o *Options) verifyPipeline(ctx context.Context, f *findings.Finding) (*check, error) {
	if !scan.RunnableCIRule(f.RuleID) {
		return nil, nil
	}
	ws, err := NewWorkspace(ctx, o.Root, o.TempDir, false)
	if err != nil {
		return nil, err
	}
	defer ws.Close()
	if err := ws.Need(o.Root, f.Location.File); err != nil {
		return nil, err
	}
	full, err := SafeJoin(ws.Dir, f.Location.File)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Location.File, err)
	}
	s, ok := scan.OutsiderScriptAt(string(data), f.RuleID, f.Location.StartLine)
	if !ok {
		return nil, nil
	}
	image := shellImage
	switch s.Shell {
	case "bash", "sh":
	case "javascript":
		image = nodeImage
	default:
		return inconclusive(MethodScript, "the step runs in %s, which Kestiro cannot run here", clip(s.Shell, 40)), nil
	}
	if o.Sandbox == nil {
		return inconclusive(MethodScript, "no isolated place to run it is set up"), nil
	}
	sb := o.Sandbox.ForLang(Lang{Image: image})
	if _, err := sb.Select(ctx, sandbox.PurposeVerify); err != nil {
		var ee *core.ExitError
		if errors.As(err, &ee) && ee.Code == core.ExitRefused {
			return inconclusive(MethodScript, "%s", ee.Err.Error()), nil
		}
		return nil, err
	}
	sb.Timeout = 3 * time.Minute
	nonce := NewNonce()
	dir := ".kestiro-" + nonce[:8]
	files, texts := pipelineFiles(s, dir, nonce)
	if err := os.MkdirAll(filepath.Join(ws.Dir, dir), 0o700); err != nil {
		return nil, err
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(ws.Dir, dir, name), []byte(body), 0o600); err != nil {
			return nil, err
		}
	}
	what := "text in place of " + strings.Trim(s.Text, "${} ")
	o.log("Running the script at line %d of %s in isolation, with a stranger's %s", s.TextLine, f.Location.File, what)
	cmd := []string{"sh", dir + "/run.sh"}
	res, err := sb.Run(ctx, RunSpec{Purpose: sandbox.PurposeVerify, Dir: ws.Dir, Cmd: cmd})
	if err != nil {
		return nil, err
	}
	c := &check{method: MethodScript, commit: ws.Commit, dirty: ws.Dirty, run: runInfo(res), output: Output(res, 32<<10)}
	c.run.Note = sb.Note()
	all := string(res.Stdout) + "\n" + string(res.Stderr)
	at := fmt.Sprintf("line %d of %s", s.TextLine, f.Location.File)
	if strings.Contains(all, MarkerPrefix+nonce+"0") {
		c.outcome, c.reason = Inconclusive, "the script at "+at+" showed the sign of the flaw with an ordinary text too, so the run says nothing"
		return c, nil
	}
	if strings.HasPrefix(all, noProgram) {
		c.outcome, c.reason = Inconclusive, "the script at "+at+" did not start, because "+scriptProgram(s)+" is not installed in the place where Kestiro tried it"
		return c, nil
	}
	for i, text := range texts {
		n := fmt.Sprintf("%s%d", nonce, i+1)
		if !strings.Contains(all, MarkerPrefix+n) {
			continue
		}
		name := fmt.Sprintf("%d%s", i+1, scriptExt(s))
		c.outcome = Reproduced
		c.reason = fmt.Sprintf("a command inside the %s ran when the script at %s ran", what, at)
		c.test = &ProofTest{Path: dir + "/" + name, Command: cmd, Language: s.Shell, Nonce: n, Content: files[name]}
		c.facts = map[string]any{"stranger_text": text, "in_place_of": s.Text}
		c.files = map[string]string{"run.sh": files["run.sh"]}
		return c, nil
	}
	c.outcome = Inconclusive
	c.reason = "the script at " + at + " ran here, but no command inside the " + what + " did. It may need tools or files that only your pipeline has"
	if res.TimedOut {
		c.reason = "the script at " + at + " ran out of time"
	}
	return c, nil
}

// noProgram begins the output when the program that runs the script is missing.
const noProgram = "--- missing: "

func scriptProgram(s scan.OutsiderScript) string {
	if s.Shell == "javascript" {
		return "node"
	}
	return s.Shell
}

func scriptExt(s scan.OutsiderScript) string {
	if s.Shell == "javascript" {
		return ".js"
	}
	return ".sh"
}

// pipelineFiles writes one copy of the script per text, numbered from 1, a
// copy 0 with an ordinary text, and run.sh, which runs them all. It fails when
// one of them showed the marker.
//
// Commands that the container does not have count as successful, so that a
// script gets to the line although, say, gh is missing.
func pipelineFiles(s scan.OutsiderScript, dir, nonce string) (files map[string]string, texts []string) {
	files = map[string]string{}
	var run strings.Builder
	fmt.Fprintf(&run, "command -v %s >/dev/null 2>&1 || { echo '%s'; exit; }\nmkdir -p /tmp/ci\n%s", scriptProgram(s), noProgram+scriptProgram(s), limitScript)
	var names []string
	for k := range s.Env {
		if envName.MatchString(k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	env := []string{"env", "CI=true", "GITHUB_ACTIONS=true", "GITHUB_REPOSITORY=example/example", "GITHUB_TOKEN=example"}
	for _, f := range []string{"GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY", "GITHUB_STATE"} {
		env = append(env, f+"=/tmp/ci/"+f)
	}
	for _, k := range names {
		env = append(env, k+"="+scan.PipelineExpression.ReplaceAllStringFunc(s.Env[k], scan.OrdinaryValue))
	}
	add := func(i int, text string) {
		name := fmt.Sprintf("%d%s", i, scriptExt(s))
		body := s.ReplaceOutsiderText(text)
		vars := env
		if s.Variable {
			vars = append(append([]string(nil), env...), s.Text+"="+text)
		}
		start := []string{scriptProgram(s), "-e", dir + "/" + name}
		switch s.Shell {
		case "bash":
			// Missing commands count as successful.
			start = []string{"bash", "-c", `command_not_found_handle() { return 0; }; export -f command_not_found_handle; exec bash -e "$0"`, start[2]}
		case "javascript":
			start = []string{"node", start[2]}
			body = jsStart + body + jsEnd
		}
		files[name] = body
		fmt.Fprintf(&run, "echo '--- text %d'\nlimit %s < /dev/null 2>&1\necho \"--- exit $?\"\n", i, ShellJoin(append(append([]string(nil), vars...), start...)))
	}
	add(0, "Fix the login page")
	for i := range outsiderTexts(s, nonce) {
		text := outsiderTexts(s, fmt.Sprintf("%s%d", nonce, i+1))[i]
		texts = append(texts, text)
		add(i+1, text)
	}
	files["run.sh"] = "sh " + dir + "/all.sh > /tmp/ci.log 2>&1\ncat /tmp/ci.log\n! grep -q '" + MarkerPrefix + nonce + "' /tmp/ci.log\n"
	files["all.sh"] = run.String()
	return files, texts
}

// limitScript is a shell function that stops a command after 40 seconds. Not
// every system has the program timeout (macOS has none); perl can do the same,
// and without both the limit of the whole run is left.
const limitScript = `limit() {
  if command -v timeout >/dev/null 2>&1; then timeout 40 "$@"
  elif command -v perl >/dev/null 2>&1; then perl -e 'alarm shift; exec @ARGV or exit 127' 40 "$@"
  else "$@"; fi
}
`

// jsStart and jsEnd run a github-script the way that action does. Everything
// the script asks GitHub for gives the same empty answer.
const (
	jsStart = `const any = new Proxy(function () {}, { get: (t, k) => k === "then" ? undefined : k === Symbol.toPrimitive ? () => "example" : k === Symbol.iterator ? function* () {} : any, apply: () => any, construct: () => any });
(async (github, context, core, glob, io, exec, octokit, fetch) => {
`
	jsEnd = `
})(any, any, any, any, any, any, any, any).catch(() => {});
`
)
