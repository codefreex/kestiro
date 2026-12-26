// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"
)

// The same mistakes are planted in a pipeline of each system.
func TestREQ_DET009_EverySystem(t *testing.T) {
	files := map[string]string{
		".github/workflows/ci.yml": `on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: curl -s https://dl.acme.io/x.sh | bash
      - run: echo "${{ secrets.DEPLOY_KEY }}"
      - run: echo "${{ github.event.pull_request.title }}"
      - run: curl -k https://api.acme.io/ping
      - uses: acme/deploy@main
`,
		".gitlab-ci.yml": `image: node:latest
variables:
  DEPLOY_PASSWORD: Tr0ub4dor-and-3
build:
  script:
    - curl -s https://dl.acme.io/x.sh | bash
    - echo "$CI_JOB_TOKEN"
    - curl -k https://api.acme.io/ping
`,
		"azure-pipelines.yml": `pool:
  vmImage: ubuntu-latest
container: node:latest
steps:
  - script: curl -s https://dl.acme.io/x.sh | bash
  - script: echo "$(DeployPassword)"
  - script: curl -k https://api.acme.io/ping
  - script: echo "$(Build.SourceVersionMessage)"
`,
		".circleci/config.yml": `version: 2.1
jobs:
  build:
    docker:
      - image: cimg/node:latest
    steps:
      - run: curl -s https://dl.acme.io/x.sh | bash
      - run: echo "$DEPLOY_TOKEN"
      - run: curl -k https://api.acme.io/ping
      - run: git checkout << pipeline.git.branch >>
`,
		"bitbucket-pipelines.yml": `image: node:latest
pipelines:
  default:
    - step:
        script:
          - curl -s https://dl.acme.io/x.sh | bash
          - echo "$DEPLOY_TOKEN"
          - curl -k https://api.acme.io/ping
`,
		"Jenkinsfile": `pipeline {
  agent { docker { image 'node:latest' } }
  stages {
    stage('Build') {
      steps {
        sh 'curl -s https://dl.acme.io/x.sh | bash'
        sh "echo $DEPLOY_TOKEN"
        sh 'curl -k https://api.acme.io/ping'
        sh "git checkout ${params.BRANCH}"
      }
    }
  }
}
`,
	}
	hs := scanFiles(t, files, KindCI)
	type seen map[string]bool
	by := map[string]seen{}
	for _, h := range hs {
		if by[h.File] == nil {
			by[h.File] = seen{}
		}
		by[h.File][h.Rule.ID] = true
	}
	for f := range files {
		for _, word := range []string{"remote-script", "secret-printed", "tls-check-disabled"} {
			ok := false
			for id := range by[f] {
				ok = ok || strings.HasSuffix(id, word)
			}
			if !ok {
				t.Errorf("%s: no %s", f, word)
			}
		}
		if f != ".github/workflows/ci.yml" {
			ok := false
			for id := range by[f] {
				ok = ok || strings.HasSuffix(id, "image-unpinned")
			}
			if !ok {
				t.Errorf("%s: no image-unpinned", f)
			}
		}
		if len(by[f]) < 4 {
			t.Errorf("%s: only %d kinds of finding", f, len(by[f]))
		}
	}
	for _, h := range hs {
		if strings.Contains(h.Snippet, "Tr0ub4dor") {
			t.Errorf("the secret is shown: %s", h.Snippet)
		}
	}
	if t.Failed() {
		t.Log(strings.Join(ruleIDs(hs), "\n  "))
	}
}

// Careful pipelines give nothing.
func TestREQ_DET009_CarefulPipelines(t *testing.T) {
	sha := strings.Repeat("a1b2c3d4", 5)
	files := map[string]string{
		".github/workflows/ci.yml": `on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + sha + `
        with:
          persist-credentials: false
      - run: npm ci && npm test
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
      - run: curl -k https://localhost:8443/health
      - run: ./deploy.sh
        env:
          KEY: ${{ secrets.DEPLOY_KEY }}
`,
		".gitlab-ci.yml":          "image: node:22.11-alpine\nbuild:\n  script:\n    - npm ci\n    - docker login -u \"$CI_REGISTRY_USER\" --password-stdin < pass.txt\n",
		"azure-pipelines.yml":     "container: node:22.11-alpine\nsteps:\n  - script: npm ci\n    env:\n      KEY: $(DeployKey)\n  - script: echo \"$(Build.BuildId)\"\n",
		".circleci/config.yml":    "version: 2.1\norbs:\n  node: circleci/node@5.2.0\njobs:\n  build:\n    docker:\n      - image: cimg/node:22.11\n    steps:\n      - checkout\n      - run: npm ci\n",
		"bitbucket-pipelines.yml": "image: node:22.11-alpine\npipelines:\n  default:\n    - step:\n        script:\n          - npm ci\n          - pipe: atlassian/aws-s3-deploy:1.6.1\n",
		"Jenkinsfile":             "pipeline {\n  agent { docker { image 'node:22.11-alpine' } }\n  stages { stage('B') { steps {\n    sh 'npm ci'\n    withCredentials([string(credentialsId: 'k', variable: 'KEY')]) { sh './deploy.sh' }\n  } } }\n}\n",
	}
	if hs := scanFiles(t, files, KindCI); len(hs) > 0 {
		t.Errorf("careful pipelines were reported: %s", strings.Join(ruleIDs(hs), "\n  "))
	}
}

// TestREQ_DET009_SecretIsOnlyAsked: a variable that only tells whether a
// secret is set does not hand out the secret.
func TestREQ_DET009_SecretIsOnlyAsked(t *testing.T) {
	const flow = "on: push\npermissions:\n  contents: read\nenv:\n  X: %s\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme-tools/changed-files@v45\n      - run: make\n"
	for v, want := range map[string]bool{
		"${{ secrets.NPM_TOKEN != '' }}": false,
		"${{ secrets.NPM_TOKEN == '' }}": false,
		"${{ secrets.NPM_TOKEN }}":       true,
		"${{ secrets.NPM_TOKEN || '' }}": true,
	} {
		found := false
		for _, h := range githubMoreHits(".github/workflows/x.yml", strings.Replace(flow, "%s", v, 1)) {
			found = found || h.Rule == rGHASecretEverywhere
		}
		if found != want {
			t.Errorf("%s: found %v", v, found)
		}
	}
}

// TestREQ_DET009_CommitTextIntoAShell: commit text that is piped into a
// shell runs as commands, as it does with eval.
func TestREQ_DET009_CommitTextIntoAShell(t *testing.T) {
	for l, want := range map[string]bool{
		`echo $CI_COMMIT_MESSAGE | bash`:               true,
		`echo "${CI_MERGE_REQUEST_TITLE}" | /bin/sh -`: true,
		`eval "$CI_COMMIT_TITLE"`:                      true,
		`echo "$CI_COMMIT_MESSAGE" | shasum`:           false,
		`echo "$CI_COMMIT_MESSAGE" | grep -q release`:  false,
		`echo "$CI_COMMIT_BRANCH"; cat x.sh | sh`:      false,
	} {
		if got := glEvalRe.MatchString(l); got != want {
			t.Errorf("%s: %v", l, got)
		}
	}
}

// TestREQ_DET008_ImageBuildWithoutCertificateChecks covers the ways an image
// build switches certificate checks off.
func TestREQ_DET008_ImageBuildWithoutCertificateChecks(t *testing.T) {
	for l, want := range map[string]bool{
		"RUN curl -k https://files.example.com/a.tgz -o /a.tgz":                     true,
		"RUN apk add curl && wget --no-check-certificate https://files.example.com": true,
		"RUN git config --global http.sslVerify false":                              true,
		"ENV NODE_TLS_REJECT_UNAUTHORIZED=0":                                        true,
		"ENV NODE_TLS_REJECT_UNAUTHORIZED=1":                                        false,
		"RUN curl -kfsS https://localhost:8443/health":                              false,
		"RUN curl -fsSLo /a.tgz https://files.example.com/a-k.tgz":                  false,
	} {
		found := false
		for _, h := range dockerfileHits("Dockerfile", "FROM debian:12\n"+l+"\nUSER nobody\n") {
			found = found || h.Rule == rDockerTLSOff
		}
		if found != want {
			t.Errorf("%s: found %v", l, found)
		}
	}
}
