// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// OutsiderScript is a pipeline script into which text from outside the
// project (an issue title, a branch name) goes. kestiro verify runs it to see
// whether such text runs as a command.
type OutsiderScript struct {
	// Shell runs the script: bash, sh, or javascript for github-script. It is
	// what the file says otherwise, for example pwsh.
	Shell string
	// Body is the script, and Line where its text begins in the file.
	Body string
	Line int
	// Text is the expression with the outsider's text, and TextLine its line.
	// In GitLab it is the name of a variable that is set when the script runs.
	Text     string
	TextLine int
	Variable bool
	// Env are the environment variables the file sets for the script.
	Env map[string]string
}

// Ref says that the outsider's text is a branch name, which cannot hold
// spaces and some other characters.
func (s OutsiderScript) Ref() bool { return branchText.MatchString(s.Text) }

// OneLine says that the text cannot hold a line break.
func (s OutsiderScript) OneLine() bool { return !longText.MatchString(s.Text) }

var (
	branchText = regexp.MustCompile(`head\.ref|head\.label|default_branch|head_ref|head_branch|_BRANCH|REF_NAME`)
	longText   = regexp.MustCompile(`(?i)body|\bmessage|_MESSAGE|_DESCRIPTION`)
	glVarRe    = regexp.MustCompile(`CI_(?:COMMIT_MESSAGE|COMMIT_TITLE|COMMIT_DESCRIPTION|COMMIT_BRANCH|COMMIT_REF_NAME|MERGE_REQUEST_TITLE|MERGE_REQUEST_DESCRIPTION|MERGE_REQUEST_SOURCE_BRANCH_NAME)\b`)
)

// RunnableCIRule says whether OutsiderScriptAt can give the script behind a
// finding of this rule.
func RunnableCIRule(id string) bool { return id == rGHAInjection.ID || id == rGLEval.ID }

// OutsiderScriptAt returns the script behind a finding of a rule for which
// RunnableCIRule is true: the one at line, or else the nearest one.
func OutsiderScriptAt(text, rule string, line int) (OutsiderScript, bool) {
	var all []OutsiderScript
	switch rule {
	case rGHAInjection.ID:
		all = githubScripts(text)
	case rGLEval.ID:
		all = gitlabScripts(text)
	}
	best, far := OutsiderScript{}, -1
	for _, s := range all {
		d := max(s.TextLine-line, line-s.TextLine)
		if far < 0 || d < far {
			best, far = s, d
		}
	}
	return best, far >= 0
}

func yamlEnv(into map[string]string, n *yaml.Node) map[string]string {
	out := map[string]string{}
	for k, v := range into {
		out[k] = v
	}
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			v := n.Content[i+1]
			if w := yget(v, "value"); w != nil {
				v = w
			}
			if v.Kind == yaml.ScalarNode {
				out[n.Content[i].Value] = v.Value
			}
		}
	}
	return out
}

func githubScripts(text string) []OutsiderScript {
	var out []OutsiderScript
	lines := strings.Split(text, "\n")
	for _, doc := range yamlDocs(text) {
		add := func(job, step *yaml.Node) {
			shell := "bash"
			for _, n := range []*yaml.Node{ypath(doc, "defaults", "run", "shell"), ypath(job, "defaults", "run", "shell"), yget(step, "shell")} {
				if n != nil && n.Value != "" {
					shell = n.Value
				}
			}
			if on := yget(job, "runs-on"); on != nil && shell == "bash" && yget(step, "shell") == nil && strings.Contains(strings.ToLower(on.Value), "windows") {
				shell = "pwsh"
			}
			env := yamlEnv(yamlEnv(yamlEnv(nil, yget(doc, "env")), yget(job, "env")), yget(step, "env"))
			body := yget(step, "run")
			if u := yget(step, "uses"); u != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(u.Value)), "actions/github-script@") {
				body, shell = ypath(step, "with", "script"), "javascript"
			}
			if body == nil {
				return
			}
			for _, m := range ghaDangerRe.FindAllString(body.Value, -1) {
				out = append(out, OutsiderScript{Shell: shell, Body: body.Value, Line: body.Line, Text: m, TextLine: lineFrom(lines, body.Line, m), Env: env})
			}
		}
		if jobs := yget(doc, "jobs"); jobs != nil && jobs.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(jobs.Content); i += 2 {
				if st := yget(jobs.Content[i+1], "steps"); st != nil {
					for _, s := range st.Content {
						add(jobs.Content[i+1], s)
					}
				}
			}
		}
		if st := ypath(doc, "runs", "steps"); st != nil {
			for _, s := range st.Content {
				add(nil, s)
			}
		}
	}
	return out
}

func gitlabScripts(text string) []OutsiderScript {
	var out []OutsiderScript
	for _, doc := range yamlDocs(text) {
		if doc.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(doc.Content); i += 2 {
			job := doc.Content[i+1]
			if job.Kind != yaml.MappingNode {
				continue
			}
			env := yamlEnv(yamlEnv(nil, yget(doc, "variables")), yget(job, "variables"))
			var body []string // GitLab runs before_script and script as one script
			for _, sec := range []string{"before_script", "script", "after_script"} {
				sc := yget(job, sec)
				if sc == nil {
					continue
				}
				items := sc.Content
				if sc.Kind == yaml.ScalarNode {
					items = []*yaml.Node{sc}
				}
				if sec == "after_script" {
					body = nil // this one runs apart
				}
				for _, it := range items {
					body = append(body, it.Value)
					if m := glEvalRe.FindString(it.Value); m != "" {
						if v := glVarRe.FindAllString(m, -1); len(v) > 0 {
							out = append(out, OutsiderScript{Shell: "bash", Body: strings.Join(body, "\n"), Line: it.Line, Text: v[len(v)-1], TextLine: it.Line, Variable: true, Env: env})
						}
					}
				}
			}
		}
	}
	return out
}

// PipelineExpression matches a value that the CI service fills in.
var PipelineExpression = regexp.MustCompile(`\$\{\{.*?\}\}`)

// ReplaceOutsiderText puts text where the outsider's text goes, and an
// ordinary word where the service fills in something else.
func (s OutsiderScript) ReplaceOutsiderText(text string) string {
	if s.Variable {
		return s.Body
	}
	const hole = "\x00"
	b := strings.ReplaceAll(s.Body, s.Text, hole)
	b = PipelineExpression.ReplaceAllStringFunc(b, OrdinaryValue)
	return strings.ReplaceAll(b, hole, text)
}

// OrdinaryValue is what stands for an expression in a trial run.
func OrdinaryValue(expr string) string {
	e := strings.ToLower(expr)
	switch {
	case strings.Contains(e, "number") || strings.Contains(e, "run_id") || strings.Contains(e, "count"):
		return "1"
	case strings.Contains(e, "sha"):
		return strings.Repeat("0", 40)
	case strings.Contains(e, "workspace"):
		return "."
	}
	return "example"
}
