// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

// GitLab, Azure Pipelines, CircleCI, Bitbucket Pipelines and Jenkins.

const (
	azFile = "azure-pipelines.yml"
	ccFile = ".circleci/config.yml"
	bbFile = "bitbucket-pipelines.yml"
	jkFile = "Jenkinsfile"

	azHead = "trigger: none\npool:\n  vmImage: ubuntu-24.04\nsteps:\n"
	ccHead = "version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/node:22.11\n    steps:\n      - checkout\n"
	bbHead = "image: node:22.11\npipelines:\n  default:\n    - step:\n        script:\n"
)

func jkStage(steps string) string {
	return "pipeline {\n  agent any\n  stages {\n    stage('Build') {\n      steps {\n        " + steps + "\n      }\n    }\n  }\n}\n"
}

var (
	glService = ciServiceRules("gitlab", "GitLab", ".gitlab-ci.yml", [6][2]string{
		{},
		{"debug:\n  image: alpine:3.20\n  script:\n    - echo $DEPLOY_TOKEN | base64\n", "debug:\n  image: alpine:3.20\n  script:\n    - echo $CI_REGISTRY_PASSWORD | docker login -u ci --password-stdin\n"},
		{}, {}, {},
		{"build:\n  image: alpine:3.20\n  script:\n    - curl --insecure https://files.example.com/tool -o tool\n", "build:\n  image: alpine:3.20\n  script:\n    - curl -fsS https://files.example.com/tool -o tool\n"},
	})
	azService = ciServiceRules("azure", "Azure", azFile, [6][2]string{
		{azHead + "  - bash: curl -sL https://get.example.com/setup.sh | bash\n", azHead + "  - bash: npm ci\n"},
		{azHead + "  - bash: echo $(deployToken)\n", azHead + "  - bash: echo $(Build.BuildId)\n"},
		{"variables:\n  deployToken: glx-9f8e7d6c5b4a3210\n" + azHead + "  - bash: ./deploy.sh\n", "variables:\n  deployTarget: production\n" + azHead + "  - bash: ./deploy.sh\n"},
		{"trigger: none\njobs:\n  - job: build\n    container: node:latest\n    steps:\n      - bash: npm test\n", "trigger: none\njobs:\n  - job: build\n    container: node:22.11\n    steps:\n      - bash: npm test\n"},
		{azHead + "  - bash: git log $(System.PullRequest.SourceBranch)\n", azHead + "  - bash: git log \"$BRANCH\"\n    env:\n      BRANCH: $(System.PullRequest.SourceBranch)\n"},
		{azHead + "  - bash: npm config set strict-ssl false\n", azHead + "  - bash: npm config set fund false\n"},
	})
	ccService = ciServiceRules("circleci", "CircleCI", ccFile, [6][2]string{
		{ccHead + "      - run: curl -sL https://get.example.com/setup.sh | bash\n", ccHead + "      - run: npm ci\n"},
		{ccHead + "      - run: echo $DEPLOY_TOKEN | rev\n", ccHead + "      - run: echo $CIRCLE_BRANCH\n"},
		{ccHead + "      - run:\n          command: ./deploy.sh\n          environment:\n            DEPLOY_TOKEN: glx-9f8e7d6c5b4a3210\n", ccHead + "      - run:\n          command: ./deploy.sh\n          environment:\n            DEPLOY_ENV: production-eu\n"},
		{"version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/node:latest\n    steps:\n      - checkout\n", ccHead},
		{ccHead + "      - run: ./release.sh << pipeline.git.branch >>\n", ccHead + "      - run: ./release.sh \"$CIRCLE_BRANCH\"\n"},
		{ccHead + "      - run: wget --no-check-certificate https://files.example.com/tool.tgz\n", ccHead + "      - run: wget https://files.example.com/tool.tgz\n"},
	})
	bbService = ciServiceRules("bitbucket", "Bitbucket", bbFile, [6][2]string{
		{bbHead + "          - curl -sL https://get.example.com/setup.sh | bash\n", bbHead + "          - npm ci\n"},
		{bbHead + "          - echo $DEPLOY_TOKEN | base64\n", bbHead + "          - echo $BITBUCKET_BUILD_NUMBER\n"},
		{bbHead + "          - pipe: atlassian/ssh-run:0.8.1\n            variables:\n              PASSWORD: glx-9f8e7d6c5b4a3210\n", bbHead + "          - pipe: atlassian/ssh-run:0.8.1\n            variables:\n              PASSWORD: $SSH_PASSWORD\n"},
		{"image: node\npipelines:\n  default:\n    - step:\n        script:\n          - npm test\n", bbHead + "          - npm test\n"},
		{bbHead + "          - eval \"./release.sh $BITBUCKET_BRANCH\"\n", bbHead + "          - ./release.sh \"$BITBUCKET_BRANCH\"\n"},
		{bbHead + "          - export GIT_SSL_NO_VERIFY=1\n", bbHead + "          - export GIT_DEPTH=1\n"},
	})
	jkService = ciServiceRules("jenkins", "Jenkins", jkFile, [6][2]string{
		{jkStage("sh 'curl -sL https://get.example.com/setup.sh | bash'"), jkStage("sh 'npm ci'")},
		{jkStage("sh 'echo $DEPLOY_TOKEN | base64'"), jkStage("sh 'echo $BUILD_NUMBER'")},
		{"pipeline {\n  agent any\n  environment {\n    DEPLOY_TOKEN = 'glx-9f8e7d6c5b4a3210'\n  }\n  stages {}\n}\n", "pipeline {\n  agent any\n  environment {\n    DEPLOY_TOKEN = credentials('deploy-token')\n  }\n  stages {}\n}\n"},
		{"pipeline {\n  agent {\n    docker { image 'node:latest' }\n  }\n  stages {}\n}\n", "pipeline {\n  agent {\n    docker { image 'node:22.11' }\n  }\n  stages {}\n}\n"},
		{jkStage("sh \"./notify.sh ${env.CHANGE_TITLE}\""), jkStage("sh './notify.sh \"$CHANGE_TITLE\"'")},
		{jkStage("sh 'curl -k https://files.example.com/tool -o tool'"), jkStage("sh 'curl -fsS https://files.example.com/tool -o tool'")},
	})

	rCCOrb = ciRule("ci.circleci-orb-unpinned", "CWE-829", core.SevMedium, true,
		"CircleCI orb not pinned to an exact version",
		"The pipeline uses an orb by a moving version (volatile, a dev label, or only a major or minor number). Whoever publishes the orb can change what runs in this pipeline, with its secrets.",
		"Give the full version, such as circleci/node@7.1.0, and update it on purpose.",
		cvssSupplyChain, ccFile,
		"version: 2.1\norbs:\n  tools: acme/tools@volatile\njobs:\n  build:\n    docker:\n      - image: cimg/node:22.11\n    steps:\n      - checkout\n",
		"version: 2.1\norbs:\n  tools: acme/tools@1.4.2\njobs:\n  build:\n    docker:\n      - image: cimg/node:22.11\n    steps:\n      - checkout\n")
	rBBPipe = ciRule("ci.bitbucket-pipe-unpinned", "CWE-829", core.SevMedium, true,
		"Bitbucket pipe not pinned to an exact version",
		"The pipeline runs a pipe without a full version. Its publisher can change what runs in this pipeline, with the secrets that are handed to it.",
		"Give the full version, or the image digest for a pipe from a container registry.",
		cvssSupplyChain, bbFile,
		bbHead+"          - pipe: docker://acme/deploy:latest\n",
		bbHead+"          - pipe: atlassian/aws-s3-deploy:1.6.0\n")
	rAZTemplate = ciRule("ci.azure-template-unpinned", "CWE-829", core.SevMedium, true,
		"Pipeline uses templates from a moving branch of another repository",
		"The pipeline takes steps from a repository on GitHub or Bitbucket without a fixed commit or tag. Whoever can push to that branch controls this pipeline and its service connections.",
		"Set ref: to a tag or commit (ref: refs/tags/v1.4.2) and update it on purpose.",
		cvssSupplyChain, azFile,
		"resources:\n  repositories:\n    - repository: templates\n      type: github\n      name: acme/ci-templates\n      endpoint: acme\nextends:\n  template: build.yml@templates\n",
		"resources:\n  repositories:\n    - repository: templates\n      type: github\n      name: acme/ci-templates\n      endpoint: acme\n      ref: refs/tags/v1.4.2\nextends:\n  template: build.yml@templates\n")
	rJKInterpolated = ciRule("ci.jenkins-secret-in-command-line", "CWE-522", core.SevMedium, true,
		"Jenkins puts a secret into the text of a command",
		"A credential is filled into a double-quoted Groovy string, so it becomes part of the command itself. Other processes on the agent can read it in the process list, and special characters in it run as shell code.",
		"Use single quotes around the script, so the shell reads the credential from its environment: sh 'curl -H \"Authorization: Bearer $TOKEN\" ...'.",
		cvssSecret, jkFile,
		jkStage("withCredentials([string(credentialsId: 'api', variable: 'API_TOKEN')]) {\n          sh \"curl -H 'Authorization: Bearer ${API_TOKEN}' https://api.example.com\"\n        }"),
		jkStage("withCredentials([string(credentialsId: 'api', variable: 'API_TOKEN')]) {\n          sh 'curl -H \"Authorization: Bearer $API_TOKEN\" https://api.example.com'\n        }"))
	rJKLibrary = ciRule("ci.jenkins-library-unpinned", "CWE-829", core.SevLow, true,
		"Jenkins shared library follows a branch",
		"The pipeline loads a shared library from a branch. Whoever can push to that branch controls this pipeline and the credentials it uses.",
		"Load a tag or commit: @Library('shared@v1.4.2').",
		cvssSupplyChain, jkFile,
		"@Library('acme-shared@main') _\npipeline {\n  agent any\n  stages {}\n}\n",
		"@Library('acme-shared@v1.4.2') _\npipeline {\n  agent any\n  stages {}\n}\n")
)

func init() {
	register(rCCOrb, rBBPipe, rAZTemplate, rJKInterpolated, rJKLibrary)
	shellVar := regexp.MustCompile(`\$\{?(\w+)\}?`)
	glService.secretRef = shellVar
	ccService.secretRef = shellVar
	bbService.secretRef = shellVar
	jkService.secretRef = shellVar
	azService.secretRef = regexp.MustCompile(`\$\((\w+)\)|\$(?:env:)?\{?(?:\w*(?:TOKEN|SECRET|PASSWORD))\}?`)

	azService.outsider = regexp.MustCompile(`(?i)\$\(\s*(?:Build\.SourceBranch(?:Name)?|Build\.SourceVersionMessage|System\.PullRequest\.SourceBranch(?:Name)?)\s*\)`)
	ccService.outsider = regexp.MustCompile(`<<\s*pipeline\.(?:git\.(?:branch|tag|commit\.(?:message|subject|author))|trigger_parameters\.\S*(?:title|message|branch|body|ref)\S*|event\.github\.(?:pull_request\.(?:title|body|head\.ref)|commits\S*message|head_commit\.message))\s*>>`)
	ccService.eval = regexp.MustCompile(`\b(?:eval|sh\s+-c|bash\s+-c)\b[^\n]*\$\{?CIRCLE_(?:BRANCH|TAG|PR_USERNAME|PR_REPONAME)\b`)
	bbService.eval = regexp.MustCompile(`\b(?:eval|sh\s+-c|bash\s+-c)\b[^\n]*\$\{?BITBUCKET_(?:BRANCH|TAG|PR_DESTINATION_BRANCH|BOOKMARK)\b`)
	jkService.eval = regexp.MustCompile(`\b(?:eval|sh\s+-c|bash\s+-c)\b[^\n]*\$\{?(?:CHANGE_(?:TITLE|BRANCH|AUTHOR_DISPLAY_NAME)|BRANCH_NAME|GIT_BRANCH|ghprb\w+|gitlab(?:SourceBranch|MergeRequestTitle))\b`)
}

func gitlabMoreHits(rel, text string) []Hit {
	var hits []Hit
	lines := strings.Split(text, "\n")
	for _, doc := range yamlDocs(text) {
		ywalk(doc, func(key string, val, in *yaml.Node) {
			if key != "script" && key != "before_script" && key != "after_script" {
				return
			}
			for _, it := range scalars(val) {
				hits = append(hits, glService.lineHits(rel, lines, it.Value, it.Line)...)
			}
		})
	}
	return hits
}

// scalars lists the texts of a value that is one text or a list of them.
func scalars(n *yaml.Node) []*yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		return []*yaml.Node{n}
	}
	var out []*yaml.Node
	if n.Kind == yaml.SequenceNode {
		for _, c := range n.Content {
			out = append(out, scalars(c)...)
		}
	}
	return out
}

func azureHits(rel, text string) []Hit {
	var hits []Hit
	lines := strings.Split(text, "\n")
	for _, doc := range yamlDocs(text) {
		if doc.Kind != yaml.MappingNode || (yget(doc, "steps") == nil && yget(doc, "jobs") == nil && yget(doc, "stages") == nil && yget(doc, "extends") == nil && yget(doc, "variables") == nil && yget(doc, "resources") == nil) {
			continue
		}
		ywalk(doc, func(key string, val, in *yaml.Node) {
			switch key {
			case "script", "bash", "pwsh", "powershell", "inlineScript":
				if val.Kind == yaml.ScalarNode {
					hits = append(hits, azService.lineHits(rel, lines, val.Value, val.Line)...)
				}
			case "variables":
				hits = append(hits, ciSecretHits(azService.secret, rel, lines, val)...)
			case "env":
				hits = append(hits, ciSecretHits(azService.secret, rel, lines, val)...)
			case "container":
				if val.Kind == yaml.ScalarNode && strings.ContainsAny(val.Value, "/:") { // a plain name refers to resources.containers
					hits = append(hits, ciImageHit(azService.image, rel, lines, val.Value, val.Line)...)
				} else if img := yget(val, "image"); img != nil {
					hits = append(hits, ciImageHit(azService.image, rel, lines, img.Value, img.Line)...)
				}
			case "containers":
				for _, c := range val.Content {
					if img := yget(c, "image"); img != nil {
						hits = append(hits, ciImageHit(azService.image, rel, lines, img.Value, img.Line)...)
					}
				}
			case "repositories":
				for _, r := range val.Content {
					typ := strings.ToLower(yvalue(yget(r, "type")))
					ref := yvalue(yget(r, "ref"))
					fixed := strings.HasPrefix(ref, "refs/tags/") || shaRe.MatchString(ref)
					if (typ == "github" || typ == "githubenterprise" || typ == "bitbucket") && !fixed && r.Kind == yaml.MappingNode {
						n := yget(r, "name")
						if n == nil {
							n = r
						}
						hits = append(hits, Hit{Rule: rAZTemplate, File: rel, Line: n.Line, Snippet: lineAt(lines, n.Line)})
					}
				}
			}
		})
	}
	return hits
}

var orbRe = regexp.MustCompile(`^([\w-]+/[\w-]+)@(.+)$`)
var fullVersionRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+`)

func circleHits(rel, text string) []Hit {
	var hits []Hit
	lines := strings.Split(text, "\n")
	for _, doc := range yamlDocs(text) {
		if orbs := yget(doc, "orbs"); orbs != nil && orbs.Kind == yaml.MappingNode {
			for i := 1; i < len(orbs.Content); i += 2 {
				o := orbs.Content[i]
				m := orbRe.FindStringSubmatch(o.Value)
				if m == nil || fullVersionRe.MatchString(m[2]) {
					continue
				}
				h := Hit{Rule: rCCOrb, File: rel, Line: o.Line, Snippet: lineAt(lines, o.Line), Title: fmt.Sprintf("CircleCI orb %s follows the moving version %q", m[1], m[2])}
				if strings.HasPrefix(m[1], "circleci/") {
					h.Severity = core.SevLow // CircleCI's own
				}
				hits = append(hits, h)
			}
		}
		ywalk(doc, func(key string, val, in *yaml.Node) {
			switch key {
			case "run":
				if val.Kind == yaml.ScalarNode {
					hits = append(hits, ccService.lineHits(rel, lines, val.Value, val.Line)...)
				} else if c := yget(val, "command"); c != nil {
					hits = append(hits, ccService.lineHits(rel, lines, c.Value, c.Line)...)
				}
			case "environment":
				hits = append(hits, ciSecretHits(ccService.secret, rel, lines, val)...)
			case "docker":
				for _, c := range val.Content {
					if img := yget(c, "image"); img != nil {
						hits = append(hits, ciImageHit(ccService.image, rel, lines, img.Value, img.Line)...)
					}
				}
			}
		})
	}
	return hits
}

func bitbucketHits(rel, text string) []Hit {
	var hits []Hit
	lines := strings.Split(text, "\n")
	for _, doc := range yamlDocs(text) {
		ywalk(doc, func(key string, val, in *yaml.Node) {
			switch key {
			case "image":
				n := val
				if val.Kind == yaml.MappingNode {
					n = yget(val, "name")
				}
				if n != nil {
					hits = append(hits, ciImageHit(bbService.image, rel, lines, n.Value, n.Line)...)
				}
			case "script", "after-script":
				for _, it := range scalars(val) {
					hits = append(hits, bbService.lineHits(rel, lines, it.Value, it.Line)...)
				}
			case "pipe":
				img := strings.TrimPrefix(val.Value, "docker://")
				_, ver, ok := strings.Cut(img[strings.LastIndex(img, "/")+1:], ":")
				if strings.Contains(img, "$") || strings.Contains(img, "@sha256:") || ok && ver != "latest" && fullVersionRe.MatchString(ver) {
					return
				}
				h := Hit{Rule: rBBPipe, File: rel, Line: val.Line, Snippet: lineAt(lines, val.Line)}
				if strings.HasPrefix(img, "atlassian/") {
					h.Severity = core.SevLow
				}
				hits = append(hits, h)
			case "variables":
				if yget(in, "pipe") != nil {
					hits = append(hits, ciSecretHits(bbService.secret, rel, lines, val)...)
				}
			}
		})
	}
	return hits
}

// ---- Jenkins ----

var (
	jkStepRe     = regexp.MustCompile(`\b(sh|bat|powershell|pwsh)\b\s*(?:\(\s*)?(?:(?:label|returnStdout|returnStatus|encoding)\s*:\s*(?:true|false|"[^"\n]*"|'[^'\n]*')\s*,\s*)*(?:script\s*:\s*)?("""|'''|"|')`)
	jkInterpRe   = regexp.MustCompile(`\$\{?\s*(?:env\.)?(\w+)`)
	jkOutsiderRe = regexp.MustCompile(`\$\{?\s*(?:env\.)?(CHANGE_(?:TITLE|BRANCH|AUTHOR(?:_DISPLAY_NAME)?|FORK)|BRANCH_NAME|GIT_BRANCH|GIT_LOCAL_BRANCH|ghprb(?:PullTitle|PullLongDescription|SourceBranch|CommentBody)|gitlab(?:SourceBranch|MergeRequestTitle|MergeRequestDescription))\b`)
	jkCredVarRe  = regexp.MustCompile(`\b(?:passwordVariable|variable|secretKeyVariable|keyFileVariable|passphraseVariable)\s*:\s*['"](\w+)['"]`)
	jkEnvCredRe  = regexp.MustCompile(`(?m)^\s*(\w+)\s*=\s*credentials\(`)
	jkEnvLitRe   = regexp.MustCompile(`(?m)^\s*(?:def\s+|String\s+)?(\w+)\s*=\s*(?:'([^'\n]+)'|"([^"\n]+)")\s*$`)
	jkImageRe    = regexp.MustCompile(`(?:\bimage\s*(?:\(\s*)?|docker\.image\(\s*)['"]([^'"\n]+)['"]`)
	jkLibRe      = regexp.MustCompile(`(?:@Library\s*\(\s*(?:value\s*=\s*)?|\blibrary\s*(?:\(\s*)?(?:identifier\s*:\s*)?)\[?\s*['"]([\w./-]+)@([\w./-]+)['"]`)
	jkCommentRe  = regexp.MustCompile(`(?m)^\s*//.*$|(?s)/\*.*?\*/`)
)

func jenkinsHits(rel, text string) []Hit {
	// Comments become spaces, so positions stay.
	text = jkCommentRe.ReplaceAllStringFunc(text, func(s string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' {
				return r
			}
			return ' '
		}, s)
	})
	var hits []Hit
	lines := strings.Split(text, "\n")
	li := newLineIndex(text)
	add := func(r *Rule, off int) {
		n := li.line(off)
		hits = append(hits, Hit{Rule: r, File: rel, Line: n, Snippet: lineAt(lines, n)})
	}
	creds := map[string]bool{}
	for _, m := range jkCredVarRe.FindAllStringSubmatch(text, -1) {
		creds[m[1]] = true
	}
	for _, m := range jkEnvCredRe.FindAllStringSubmatch(text, -1) {
		creds[m[1]], creds[m[1]+"_PSW"] = true, true
	}
	for i := 0; i < len(text); {
		m := jkStepRe.FindStringSubmatchIndex(text[i:])
		if m == nil {
			break
		}
		quote, start := text[i+m[4]:i+m[5]], i+m[5]
		end := groovyEnd(text, start, quote)
		body := text[start:end]
		if quote[0] == '"' {
			seen := map[string]bool{}
			for _, v := range jkOutsiderRe.FindAllStringIndex(body, -1) {
				if (v[0] == 0 || body[v[0]-1] != '\\') && !seen["out"] {
					seen["out"] = true
					add(jkService.inject, start+v[0])
				}
			}
			for _, v := range jkInterpRe.FindAllStringSubmatchIndex(body, -1) {
				if (v[0] == 0 || body[v[0]-1] != '\\') && creds[body[v[2]:v[3]]] && !seen["cred"] {
					seen["cred"] = true
					add(rJKInterpolated, start+v[0])
				}
			}
		}
		hits = append(hits, jkService.lineHits(rel, lines, body, li.line(start))...)
		i = end + len(quote)
		if i > len(text) {
			break
		}
	}
	for _, m := range jkEnvLitRe.FindAllStringSubmatchIndex(text, -1) {
		a, b := m[4], m[5]
		if a < 0 {
			a, b = m[6], m[7]
		}
		name, val := text[m[2]:m[3]], text[a:b]
		if literalSecret(name, val) && !strings.Contains(strings.ToLower(name), "id") && !looksLikeCode(val) && !strings.ContainsAny(val, " /") {
			n := li.line(m[2])
			hits = append(hits, Hit{Rule: jkService.secret, File: rel, Line: n, Snippet: maskValue(lineAt(lines, n), val)})
		}
	}
	for _, m := range jkImageRe.FindAllStringSubmatchIndex(text, -1) {
		hits = append(hits, ciImageHit(jkService.image, rel, lines, text[m[2]:m[3]], li.line(m[2]))...)
	}
	for _, m := range jkLibRe.FindAllStringSubmatchIndex(text, -1) {
		if ver := text[m[4]:m[5]]; !fullVersionRe.MatchString(ver) && !shaRe.MatchString(ver) && !regexp.MustCompile(`\d+\.\d+`).MatchString(ver) {
			add(rJKLibrary, m[2])
		}
	}
	return hits
}

// groovyEnd finds the end of a Groovy string that begins at i.
func groovyEnd(s string, i int, quote string) int {
	for ; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if strings.HasPrefix(s[i:], quote) || len(quote) == 1 && s[i] == '\n' {
			return i
		}
	}
	return len(s)
}
