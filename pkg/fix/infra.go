// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/safeyaml"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

// FileCheck is one check of changed settings files by the tool that will read
// them (FIX-009).
type FileCheck struct {
	Tool   string `json:"tool"`
	Target string `json:"target"`
	// State is passed, failed or skipped.
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// File check states.
const (
	FilePassed  = "passed"
	FileFailed  = "failed"
	FileSkipped = "skipped"
)

// fileTool checks one group of files.
type fileTool struct {
	name   string
	target string
	files  []string
	run    func(ctx context.Context, dir string) (ok bool, out string, err error)
}

// errNoTool means that the tool is not here or cannot be used now.
var errNoTool = errors.New("not available")

// OpenTofu reads Terraform files, and its licence allows us to use it for
// everybody. kubeconform checks Kubernetes files against the published schemas.
var (
	tofuLang = verify.Lang{Name: "unknown", Image: "ghcr.io/opentofu/opentofu:1.10", Registries: []string{"registry.opentofu.org", "registry.terraform.io",
		"releases.hashicorp.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}}
	kubeconformLang = verify.Lang{Name: "unknown", Image: "ghcr.io/yannh/kubeconform:v0.7.0-alpine", Registries: []string{"raw.githubusercontent.com"}}
)

func isDockerfile(f string) bool {
	b := strings.ToLower(path.Base(f))
	return b == "dockerfile" || b == "containerfile" || strings.HasPrefix(b, "dockerfile.") || strings.HasSuffix(b, ".dockerfile")
}

func isTerraform(f string) bool {
	e := strings.ToLower(path.Ext(f))
	return e == ".tf" || e == ".tofu"
}

// isKubernetes reports whether a YAML file holds Kubernetes objects. A Helm
// template does not: it is no YAML before Helm has filled it in.
func isKubernetes(data []byte) bool {
	if bytes.Contains(data, []byte("{{")) {
		return false
	}
	if safeyaml.Check(data) != nil {
		return false
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	found := false
	for {
		var v struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
		}
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			return found
		}
		if err != nil {
			return false
		}
		if v.APIVersion != "" && v.Kind != "" {
			found = true
		}
	}
}

func (e *engine) fileTools(dir string, files []string) []fileTool {
	var out []fileTool
	tf := map[string]bool{}
	var kube []string
	for _, f := range files {
		full, err := verify.SafeJoin(dir, f)
		if err != nil {
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			continue // deleted
		}
		switch ext := strings.ToLower(path.Ext(f)); {
		case isTerraform(f):
			if d := path.Dir(f); !tf[d] {
				tf[d] = true
				out = append(out, fileTool{name: "terraform validate", target: d, files: []string{f}, run: func(ctx context.Context, dir string) (bool, string, error) { return e.terraform(ctx, dir, d) }})
			}
		case isDockerfile(f):
			out = append(out, fileTool{name: "docker build --check", target: f, files: []string{f}, run: func(ctx context.Context, dir string) (bool, string, error) { return e.dockerCheck(ctx, dir, f) }})
		case (ext == ".yml" || ext == ".yaml") && isKubernetes(data):
			kube = append(kube, f)
		}
	}
	if len(kube) > 0 {
		out = append(out, fileTool{name: "kubeconform", target: strings.Join(kube, ", "), files: kube, run: func(ctx context.Context, dir string) (bool, string, error) { return e.kubeconform(ctx, dir, kube) }})
	}
	return out
}

// checkFiles has the changed settings files read by their own tools. Problems
// that the unchanged files had too do not count against a candidate.
func (e *engine) checkFiles(ctx context.Context, dir string, c *Candidate) error {
	for _, t := range e.fileTools(dir, c.Files) {
		done := e.step(StepFiles, c.N, fmt.Sprintf("Checking %s with %s", t.target, t.name))
		ok, out, err := t.run(ctx, dir)
		if ctx.Err() != nil {
			done(StepFailed, "stopped", nil)
			return ctx.Err()
		}
		fc := FileCheck{Tool: t.name, Target: t.target, State: FilePassed}
		switch {
		case err != nil:
			fc.State, fc.Detail = FileSkipped, clipText(oneParagraph(err.Error()), 300)
			done(StepSkipped, fc.Detail, nil)
		case ok:
			done(StepDone, "", nil)
		default:
			was, old, err := t.run(ctx, e.base.Dir)
			if err == nil && !was && len(newProblems(old, out)) == 0 {
				fc.Detail = "It reports the same problems as before the change"
				done(StepDone, fc.Detail, nil)
				break
			}
			fc.State, fc.Detail = FileFailed, clipText(oneParagraph(firstProblem(old, out)), 300)
			done(StepFailed, fc.Detail, nil)
			c.Valid = boolp(false)
			if c.Discarded == "" {
				c.Discarded = t.name + " does not accept the changed files: " + fc.Detail
			}
		}
		c.FileChecks = append(c.FileChecks, fc)
	}
	return nil
}

func firstProblem(before, after string) string {
	if p := newProblems(before, after); len(p) > 0 {
		return strings.Join(p, " ")
	}
	return after
}

// inTool runs a command in a tool's own image, apart from the project's.
func (e *engine) inTool(ctx context.Context, l verify.Lang, dir, script string) (sandbox.Result, error) {
	if e.o.Offline {
		return sandbox.Result{}, fmt.Errorf("%w: it needs the network, which is off", errNoTool)
	}
	sb := *e.o.Sandbox
	sb.Image, sb.Timeout = "", 5*time.Minute
	r, err := sb.ForLang(l).Run(ctx, verify.RunSpec{Purpose: sandbox.PurposeFix, Dir: dir, Cmd: []string{"sh", "-c", script}, Lang: l, Online: true, OutputLimit: 4 << 20})
	switch {
	case err != nil:
		return r, fmt.Errorf("%w: %s", errNoTool, shortErr(err))
	case r.TimedOut:
		return r, fmt.Errorf("%w: it ran out of time", errNoTool)
	case r.LimitHit != "":
		return r, fmt.Errorf("%w: it ran out of %s", errNoTool, r.LimitHit)
	case r.ExitCode == 126 || r.ExitCode == 127:
		return r, fmt.Errorf("%w: it is not installed in the image", errNoTool)
	}
	return r, nil
}

// terraform validates one module. The providers it downloads are programs, so
// this runs only in isolation, never on this computer itself.
func (e *engine) terraform(ctx context.Context, dir, module string) (bool, string, error) {
	const start, ran = "init-failed", "kestiro-tool-started\n"
	script := "cd " + verify.ShellJoin([]string{module}) + ` || exit 126
tool=tofu; command -v tofu >/dev/null 2>&1 || tool=terraform
command -v $tool >/dev/null 2>&1 || exit 127
printf '` + strings.TrimSpace(ran) + `\n'
rm -rf .terraform .terraform.lock.hcl
if ! $tool init -backend=false -input=false -no-color >/tmp/init 2>&1; then
  $tool validate -no-color >/tmp/validate 2>&1
  if grep -q -i -e 'argument or block definition' -e 'invalid expression' -e 'unclosed' -e 'terraform encountered problems during init' -e 'opentofu encountered problems during init' /tmp/init; then cat /tmp/init; exit 1; fi
  echo ` + start + `; tail -c 600 /tmp/init; exit 2
fi
$tool validate -no-color`
	// Without its first line the tool never read the files. What is there
	// instead is the word of the container program, and says nothing about them.
	var r sandbox.Result
	var rest []byte
	for try, ok := 0, false; !ok; try++ {
		var err error
		if r, err = e.inTool(ctx, tofuLang, dir, script); err != nil {
			return false, "", err
		}
		if rest, ok = bytes.CutPrefix(r.Stdout, []byte(ran)); !ok && try == 2 {
			return false, "", fmt.Errorf("%w: the container could not start: %s", errNoTool, clipText(oneParagraph(verify.Output(r, 600)), 200))
		}
	}
	r.Stdout = rest
	out := verify.Output(r, 6000)
	if r.ExitCode == 2 && strings.Contains(out, start) {
		return false, "", fmt.Errorf("%w: the providers or modules could not be downloaded: %s", errNoTool, strings.TrimSpace(strings.ReplaceAll(out, start, "")))
	}
	return r.ExitCode == 0, out, nil
}

// kubeconform checks Kubernetes files against the published schemas: with the
// program on this computer when it is here (it only reads the files), else in
// isolation.
func (e *engine) kubeconform(ctx context.Context, dir string, files []string) (bool, string, error) {
	args := append([]string{"-strict", "-ignore-missing-schemas", "-output", "json"}, files...)
	var out []byte
	if bin, err := exec.LookPath("kubeconform"); err == nil && !e.o.Offline {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = dir
		out, _ = cmd.Output()
	} else {
		r, err := e.inTool(ctx, kubeconformLang, dir, "b=$(command -v kubeconform || echo /kubeconform); [ -x $b ] || exit 127; exec $b "+verify.ShellJoin(args))
		if err != nil {
			return false, "", err
		}
		out = r.Stdout
	}
	return readKubeconform(out)
}

func readKubeconform(out []byte) (bool, string, error) {
	var v struct {
		Resources []struct {
			Filename string `json:"filename"`
			Kind     string `json:"kind"`
			Name     string `json:"name"`
			Status   string `json:"status"`
			Msg      string `json:"msg"`
		} `json:"resources"`
	}
	if json.Unmarshal(out, &v) != nil {
		return false, "", fmt.Errorf("%w: it gave no answer: %s", errNoTool, clipText(redact.String(strings.TrimSpace(string(out))), 200))
	}
	var bad []string
	for _, r := range v.Resources {
		switch r.Status {
		case "statusInvalid":
			bad = append(bad, fmt.Sprintf("%s: %s %s: %s", r.Filename, r.Kind, r.Name, r.Msg))
		case "statusError":
			if strings.Contains(r.Msg, "failed downloading schema") || strings.Contains(r.Msg, "failed initializing schema") {
				return false, "", fmt.Errorf("%w: the schemas could not be downloaded", errNoTool)
			}
			bad = append(bad, fmt.Sprintf("%s: %s", r.Filename, r.Msg))
		}
	}
	return len(bad) == 0, strings.Join(bad, "\n"), nil
}

var syntaxLine = regexp.MustCompile(`(?im)^\s*#\s*(?:syntax|check)\s*=\s*(\S+)`)

// dockerCheck has Docker's own build checks read a Dockerfile. Nothing is
// built and no step of the file runs.
func (e *engine) dockerCheck(ctx context.Context, dir, file string) (bool, string, error) {
	if e.o.Offline {
		return false, "", fmt.Errorf("%w: it looks up the base image, and the network is off", errNoTool)
	}
	full, err := verify.SafeJoin(dir, file)
	if err != nil {
		return false, "", err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return false, "", err
	}
	for _, m := range syntaxLine.FindAllStringSubmatch(string(data), -1) {
		// This line names an image that reads the file. Only Docker's own is run.
		if strings.HasPrefix(strings.ToLower(m[0]), "# syntax") && !strings.HasPrefix(m[1], "docker/dockerfile:") && !strings.HasPrefix(m[1], "docker.io/docker/dockerfile:") {
			return false, "", fmt.Errorf("%w: the file asks for its own build program (%s), which Kestiro does not run", errNoTool, m[1])
		}
	}
	bin, err := exec.LookPath("docker")
	if err != nil {
		return false, "", fmt.Errorf("%w: Docker is not installed", errNoTool)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// An empty folder as the context: the checks need the file only.
	empty, err := os.MkdirTemp(e.o.TempDir, "kestiro-check-")
	if err != nil {
		return false, "", err
	}
	defer os.RemoveAll(empty)
	cmd := exec.CommandContext(ctx, bin, "buildx", "build", "--check", "--progress=plain", "-f", "-", empty)
	cmd.Stdin = bytes.NewReader(data)
	cmd.WaitDelay = 5 * time.Second
	raw, err := cmd.CombinedOutput()
	return readDockerCheck(string(raw), err)
}

var (
	dockerFinding = regexp.MustCompile(`(?m)^(WARNING|ERROR): .+$`)
	dockerParse   = regexp.MustCompile(`(?mi)^(?:ERROR: failed to (?:solve|build):.*|.*dockerfile parse error.*|.*unknown instruction.*)$`)
)

func readDockerCheck(out string, err error) (bool, string, error) {
	out = ansi.ReplaceAllString(out, "")
	if err == nil || strings.Contains(out, "Check complete, no warnings found") {
		return true, "", nil
	}
	if dockerParse.MatchString(out) && regexp.MustCompile(`(?i)parse error|unknown instruction|syntax error`).MatchString(out) {
		return false, strings.Join(dockerParse.FindAllString(out, 3), "\n"), nil
	}
	if strings.Contains(out, "Check complete,") {
		return false, strings.Join(dockerFinding.FindAllString(out, 20), "\n"), nil
	}
	why := strings.TrimSpace(out)
	if i := strings.LastIndexByte(why, '\n'); i >= 0 {
		why = why[i+1:]
	}
	return false, "", fmt.Errorf("%w: %s", errNoTool, clipText(redact.String(why), 200))
}

// ---------------------------------------------------------------------------

var hclBlock = regexp.MustCompile(`(?m)^\s*(resource|module|variable|output|provider|data|locals|terraform|moved|import|removed|check)\b`)

// ValidateFiles checks that changed settings files still parse: YAML and
// JSON fully, Terraform for balanced blocks and quotes. It returns the
// problems found (empty when all are valid) and whether any file was a
// settings file at all.
func ValidateFiles(dir string, files []string) (problems []string, checked bool) {
	return validateFiles(dir, files, "")
}

// validateFiles knows the unchanged project as well (before, "" when there is
// none): a file that did not parse there either, such as a Helm template, says
// nothing.
func validateFiles(dir string, files []string, before string) (problems []string, checked bool) {
	for _, f := range files {
		p, ok := validateFile(dir, f)
		if !ok {
			continue
		}
		if p != "" && before != "" {
			if old, ok := validateFile(before, f); ok && old != "" {
				continue
			}
		}
		checked = true
		if p != "" {
			problems = append(problems, p)
		}
	}
	return problems, checked
}

var fromLine = regexp.MustCompile(`(?im)^\s*FROM\s+\S+`)

func validateFile(dir, f string) (problem string, checked bool) {
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
	if err != nil {
		return "", false // deleted
	}
	ext := strings.ToLower(path.Ext(f))
	switch {
	case ext == ".yml" || ext == ".yaml":
		if err := safeyaml.Check(data); err != nil {
			return fmt.Sprintf("%s cannot be checked: %v", f, err), true
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var v any
			if err := dec.Decode(&v); errors.Is(err, io.EOF) {
				return "", true
			} else if err != nil {
				return fmt.Sprintf("%s is not valid YAML: %v", f, err), true
			}
		}
	case ext == ".json":
		if !json.Valid(data) && !slices.Contains([]string{"tsconfig.json", "jsconfig.json", "devcontainer.json"}, strings.ToLower(path.Base(f))) {
			return f + " is not valid JSON", true
		}
		return "", true
	case isTerraform(f):
		if p := checkHCL(string(data)); p != "" {
			return f + ": " + p, true
		}
		return "", true
	case isDockerfile(f):
		if !fromLine.Match(data) {
			return f + " has no FROM line", true
		}
		return "", true
	}
	return "", false
}

func checkHCL(s string) string {
	depth := 0
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth < 0 {
				return "has a closing brace without an opening one"
			}
		}
	}
	if inStr {
		return "has an unclosed quote"
	}
	if depth != 0 {
		return "has unbalanced braces"
	}
	if strings.TrimSpace(s) != "" && !hclBlock.MatchString(s) {
		return "has no Terraform blocks"
	}
	return ""
}
