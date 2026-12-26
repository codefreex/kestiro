// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	ghaHead = "on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
	ghaPin  = "@11bd71901bbe5b1630ceea73d27597364c9af683"
)

var (
	ghaService = ciServiceRules("github", "GitHub Actions", ghaWF, [6][2]string{
		{ghaHead + "      - run: curl -sSL https://get.example.com/setup.sh | bash\n", ghaHead + "      - run: curl -sSf https://sh.rustup.rs | sh\n"},
		{ghaHead + "      - run: echo \"${{ secrets.DEPLOY_TOKEN }}\" | base64\n", ghaHead + "      - run: echo \"${{ secrets.DEPLOY_TOKEN }}\" | docker login -u ci --password-stdin\n"},
		{ghaHead + "      - run: ./deploy.sh\n        env:\n          DEPLOY_TOKEN: \"glx-9f8e7d6c5b4a3210\"\n", ghaHead + "      - run: ./deploy.sh\n        env:\n          DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n"},
		{"on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    container: node:latest\n    steps:\n      - run: npm test\n", "on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    container: node:22.11\n    steps:\n      - run: npm test\n"},
		{},
		{ghaHead + "      - run: curl -k https://files.example.com/tool.tar.gz -o tool.tar.gz\n", ghaHead + "      - run: curl -fsS https://files.example.com/tool.tar.gz -o tool.tar.gz\n"},
	})

	rGHAAllSecrets = ciRule("ci.github-all-secrets-exposed", "CWE-200", core.SevHigh, true,
		"Workflow hands out every secret of the repository",
		"The whole secrets collection is turned into text with toJSON(secrets), or passed on with secrets: inherit to a workflow in another repository. One bad step or a change in that repository then leaks every secret, not only the one that is needed.",
		"Pass only the secrets that the step or the called workflow needs, by name.",
		cvssSecret, ghaWF,
		ghaHead+"      - run: ./deploy.sh\n        env:\n          ALL: ${{ toJSON(secrets) }}\n",
		ghaHead+"      - run: ./deploy.sh\n        env:\n          DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n")
	rGHASecretEverywhere = ciRule("ci.github-secret-in-every-step", "CWE-522", core.SevMedium, false,
		"Secret is given to every step, including third-party actions",
		"A secret is set as an environment variable for a whole workflow or job that also runs a third-party action by a movable tag. If that action is taken over, it can read the secret, as happened to thousands of repositories in March 2025.",
		"Set the variable only on the step that uses it, and pin third-party actions to a commit.",
		cvssSupplyChain, ghaWF,
		"on: push\npermissions:\n  contents: read\nenv:\n  NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme-tools/changed-files@v45\n      - run: npm publish\n",
		"on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme-tools/changed-files@v45\n      - run: npm publish\n        env:\n          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n")
	rGHAArtifact = ciRule("ci.github-token-in-artifact", "CWE-522", core.SevHigh, true,
		"Workflow uploads its checkout, with the access token inside",
		"actions/checkout before version 6 writes the workflow's token into .git/config, and this workflow uploads the whole folder as an artifact. On a public repository anyone can download the artifact and use the token while the run is still going.",
		"Upload only the build output, or set persist-credentials: false on the checkout step.",
		cvssSecret, ghaWF,
		ghaHead+"      - uses: actions/checkout@v4\n      - uses: actions/upload-artifact@v4\n        with:\n          name: out\n          path: .\n",
		ghaHead+"      - uses: actions/checkout@v4\n      - uses: actions/upload-artifact@v4\n        with:\n          name: out\n          path: dist\n")
	rGHAWorkflowRun = ciRule("ci.github-privileged-run-of-outside-code", "CWE-829", core.SevHigh, false,
		"Workflow with secrets checks out code from a pull request",
		"The workflow starts after another workflow or on a comment, so it has secrets and write access, and it checks out the code of a pull request. Anyone who opens a pull request can get their code run with those rights.",
		"Never check out or build pull request code in this workflow. Build in a pull_request workflow without secrets and pass only checked data on.",
		cvssNetCritical, ghaWF,
		"on:\n  workflow_run:\n    workflows: [test]\npermissions:\n  contents: write\njobs:\n  report:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.workflow_run.head_sha }}\n      - run: npm ci\n",
		"on:\n  workflow_run:\n    workflows: [test]\npermissions:\n  contents: write\njobs:\n  report:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci\n")
	rGHAEnvInjection = ciRule("ci.github-env-injection", "CWE-74", core.SevHigh, true,
		"Text from outsiders is written into the workflow's environment",
		"A step writes a value that outsiders choose into GITHUB_ENV or GITHUB_PATH. With a line break in it they can set any variable, such as NODE_OPTIONS or LD_PRELOAD, and run code in the steps that follow.",
		"Do not write outside text to GITHUB_ENV or GITHUB_PATH. Pass it to the step that needs it through env:, or remove line breaks and check it against a strict pattern first.",
		cvssNetHigh, ghaWF,
		"on: pull_request_target\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: echo \"TITLE=$TITLE\" >> $GITHUB_ENV\n",
		"on: pull_request_target\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          NUMBER: ${{ github.event.pull_request.number }}\n        run: echo \"NUMBER=$NUMBER\" >> $GITHUB_ENV\n")
	rGHAOldCommands = ciRule("ci.github-unsafe-commands-allowed", "CWE-749", core.SevHigh, true,
		"Workflow allows the retired log commands",
		"ACTIONS_ALLOW_UNSECURE_COMMANDS brings back set-env and add-path, which GitHub removed because any text a step prints could set variables and run code in later steps.",
		"Remove the setting and write to the GITHUB_ENV and GITHUB_PATH files instead.",
		cvssNetHigh, ghaWF,
		ghaHead+"      - run: make\n        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n",
		ghaHead+"      - run: make\n        env:\n          ACTIONS_STEP_DEBUG: true\n")
	rGHASelfHosted = ciRule("ci.github-own-runner-for-pull-requests", "CWE-668", core.SevMedium, false,
		"Pull requests run on your own computer",
		"The workflow runs pull requests on a self-hosted runner. On a public repository, anyone can open a pull request whose code then runs on that computer and may stay there after the job.",
		"Use GitHub's runners for pull requests, or runners that are wiped after every job, and require approval for people outside the project.",
		cvssNetHigh, ghaWF,
		"on: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: make\n",
		"on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: make\n")
)

func init() {
	register(rGHAAllSecrets, rGHASecretEverywhere, rGHAArtifact, rGHAWorkflowRun, rGHAEnvInjection, rGHAOldCommands, rGHASelfHosted)
	ghaService.secretRef = regexp.MustCompile(`\$\{\{\s*secrets\.\w+\s*\}\}|\$(?:env:)?\{?(\w+)\}?`)
}

var (
	allSecretsRe = regexp.MustCompile(`(?i)\$\{\{[^}]*toJSON\(\s*secrets\s*\)`)
	// secretAsked matches an expression that only tells whether a secret is
	// set: its value is true or false.
	secretAsked   = regexp.MustCompile(`^\s*\$\{\{\s*!?\s*secrets\.\w+\s*(?:[!=]=\s*(?:''|null)\s*)\}\}\s*$`)
	secretsExprRe = regexp.MustCompile(`\$\{\{[^}]*\bsecrets\.(\w+)`)
	envFileRe     = regexp.MustCompile(`>>\s*["']?\$\{?(?:GITHUB_ENV|GITHUB_PATH|env:GITHUB_ENV|env:GITHUB_PATH)`)
	guardIfRe     = regexp.MustCompile(`(?i)author_association|head\.repo\.full_name\s*==|head_repository\.full_name\s*==|github\.actor|getCollaboratorPermission|permission-check|workflow_run\.event\s*!=\s*'pull_request'|workflow_run\.event\s*==\s*'push'`)
	prNumberRef   = regexp.MustCompile(`refs/pull/|github\.event\.issue\.number|github\.event\.pull_request\.head\.(?:sha|ref)|github\.event\.workflow_run\.head_(?:sha|branch)|head_ref`)
	versionMajor  = regexp.MustCompile(`^v(\d+)`)
)

// githubMoreHits are the checks on secrets and on workflows that outsiders
// can start.
func githubMoreHits(rel, text string) []Hit {
	var hits []Hit
	lines := strings.Split(text, "\n")
	at := func(r *Rule, line int, sev core.Severity) {
		hits = append(hits, Hit{Rule: r, File: rel, Line: line, Snippet: lineAt(lines, line), Severity: sev})
	}
	for _, doc := range yamlDocs(text) {
		trig := triggers(doc)
		ywalk(doc, func(key string, val, in *yaml.Node) {
			switch {
			case val.Kind == yaml.ScalarNode && allSecretsRe.MatchString(val.Value):
				at(rGHAAllSecrets, lineFrom(lines, val.Line, "ecrets"), "")
			case key == "ACTIONS_ALLOW_UNSECURE_COMMANDS" && ybool(val):
				at(rGHAOldCommands, val.Line, "")
			case key == "env":
				hits = append(hits, ciSecretHits(ghaService.secret, rel, lines, val)...)
			}
		})
		if runs := ypath(doc, "runs", "steps"); runs != nil {
			for _, st := range runs.Content {
				if run := yget(st, "run"); run != nil {
					hits = append(hits, ghaService.lineHits(rel, lines, run.Value, run.Line)...)
				}
			}
		}
		jobs := yget(doc, "jobs")
		if jobs == nil || jobs.Kind != yaml.MappingNode {
			continue
		}
		topSecret := secretInEnv(yget(doc, "env"))
		for i := 0; i+1 < len(jobs.Content); i += 2 {
			job := jobs.Content[i+1]
			if job.Kind != yaml.MappingNode {
				continue
			}
			if u, s := yget(job, "uses"), yget(job, "secrets"); u != nil && s != nil && s.Kind == yaml.ScalarNode && s.Value == "inherit" && !strings.HasPrefix(u.Value, "./") {
				sev := core.SevMedium
				if _, ver, ok := strings.Cut(u.Value, "@"); ok && shaRe.MatchString(ver) {
					sev = core.SevLow
				}
				hits = append(hits, Hit{Rule: rGHAAllSecrets, File: rel, Line: s.Line, Snippet: lineAt(lines, s.Line), Severity: sev, Label: core.LabelLead,
					Title: "Every secret is passed to a workflow in another repository"})
			}
			if c := yget(job, "container"); c != nil {
				if c.Kind == yaml.MappingNode {
					c = yget(c, "image")
				}
				if c != nil {
					hits = append(hits, ciImageHit(ghaService.image, rel, lines, c.Value, c.Line)...)
				}
			}
			if sv := yget(job, "services"); sv != nil && sv.Kind == yaml.MappingNode {
				for j := 1; j < len(sv.Content); j += 2 {
					if img := yget(sv.Content[j], "image"); img != nil {
						hits = append(hits, ciImageHit(ghaService.image, rel, lines, img.Value, img.Line)...)
					}
				}
			}
			if trig["pull_request"] || trig["pull_request_target"] {
				if r := yget(job, "runs-on"); r != nil && ownRunner(r) {
					at(rGHASelfHosted, r.Line, "")
				}
			}
			jobSecret := secretInEnv(yget(job, "env"))
			if jobSecret == nil {
				jobSecret = topSecret
			}
			steps := yget(job, "steps")
			if steps == nil {
				continue
			}
			tokenKept, guarded := 0, guardIfRe.MatchString(yvalue(yget(job, "if")))
			for _, st := range steps.Content {
				if guardIfRe.MatchString(yvalue(yget(st, "if"))) || guardIfRe.MatchString(yvalue(yget(st, "run"))) {
					guarded = true
				}
				use := strings.TrimSpace(yvalue(yget(st, "uses")))
				low := strings.ToLower(use)
				if use != "" {
					if _, bad := unpinnedAction(use); bad && jobSecret != nil && !strings.HasPrefix(use, "docker://") {
						at(rGHASecretEverywhere, jobSecret.Line, "")
						jobSecret = nil // once a job
						topSecret = nil
					}
				}
				if strings.HasPrefix(low, "actions/checkout@") {
					ver := versionMajor.FindStringSubmatch(strings.TrimPrefix(low, "actions/checkout@"))
					if pc := ypath(st, "with", "persist-credentials"); (pc == nil || !strings.EqualFold(pc.Value, "false")) && ver != nil && len(ver[1]) == 1 && ver[1] < "6" && ypath(st, "with", "path") == nil {
						tokenKept = st.Line
					}
					if ref := yvalue(ypath(st, "with", "ref")); (trig["workflow_run"] || trig["issue_comment"]) && !trig["pull_request_target"] && prNumberRef.MatchString(ref) && !guarded {
						at(rGHAWorkflowRun, ypath(st, "with", "ref").Line, "")
					}
				}
				if p := ypath(st, "with", "path"); p != nil && tokenKept > 0 && strings.HasPrefix(low, "actions/upload-artifact@") && wholeCheckout(p.Value) {
					hidden := ybool(ypath(st, "with", "include-hidden-files"))
					// From v4.4 hidden folders such as .git stay out by default.
					if v := versionMajor.FindStringSubmatch(strings.TrimPrefix(low, "actions/upload-artifact@")); hidden || v != nil && v[1] <= "3" && len(v[1]) == 1 {
						at(rGHAArtifact, p.Line, "")
					} else {
						hits = append(hits, Hit{Rule: rGHAArtifact, File: rel, Line: p.Line, Snippet: lineAt(lines, p.Line), Severity: core.SevLow, Label: core.LabelLead,
							Title:       "Workflow uploads its whole checkout",
							Description: "The whole folder is uploaded as an artifact. Newer versions of actions/upload-artifact leave out hidden folders, so the access token in .git should not be included, but older 4.x versions did include it, and any other file a step wrote is published too."})
					}
				}
				run := yget(st, "run")
				if run == nil {
					continue
				}
				hits = append(hits, ghaService.lineHits(rel, lines, run.Value, run.Line)...)
				outside := map[string]bool{}
				for _, env := range []*yaml.Node{yget(doc, "env"), yget(job, "env"), yget(st, "env")} {
					if env == nil || env.Kind != yaml.MappingNode {
						continue
					}
					for k := 0; k+1 < len(env.Content); k += 2 {
						if ghaDangerRe.MatchString(env.Content[k+1].Value) && !branchText.MatchString(env.Content[k+1].Value) {
							outside[env.Content[k].Value] = true
						}
					}
				}
				for _, l := range strings.Split(run.Value, "\n") {
					if !envFileRe.MatchString(l) {
						continue
					}
					bad := false
					for v := range outside {
						if regexp.MustCompile(`\$(?:\{|env:)?` + regexp.QuoteMeta(v) + `\b`).MatchString(l) {
							bad = true
						}
					}
					if bad {
						at(rGHAEnvInjection, lineFrom(lines, run.Line, strings.TrimSpace(l)), "")
					}
				}
			}
		}
	}
	return hits
}

func yvalue(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}

// secretInEnv returns the first variable that holds a secret.
func secretInEnv(env *yaml.Node) *yaml.Node {
	if env == nil || env.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(env.Content); i += 2 {
		v := env.Content[i+1].Value
		if m := secretsExprRe.FindStringSubmatch(v); m != nil && m[1] != "GITHUB_TOKEN" && !secretAsked.MatchString(v) {
			return env.Content[i]
		}
	}
	return nil
}

func ownRunner(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value == "self-hosted"
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if c.Value == "self-hosted" {
				return true
			}
		}
	}
	return false
}

func wholeCheckout(p string) bool {
	for _, l := range strings.Split(p, "\n") {
		switch strings.TrimSpace(l) {
		case ".", "./", "*", "**", "./**", "${{ github.workspace }}", "${{github.workspace}}":
			return true
		}
	}
	return false
}
