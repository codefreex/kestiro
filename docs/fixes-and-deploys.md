# From a fix to production

What happens after Kestiro has made a fix: the pull request, merging, taking it
back, and the check after a deploy.

## What a fix must show first

Every candidate runs in isolation, away from your computer.

- A new test fails on your code and passes with the change. For a package or a
  settings file, Kestiro's own check finds the flaw before the change and not
  after it.
- Your project still builds, its tests pass as before, and its own linters and
  formatters report nothing new. A candidate that changes a test you already
  have is not used.
- Settings files are also checked with `terraform validate`, `kubeconform` or
  `kubectl`, and `docker build --check`, when these programs are there.
- A model of another maker reviews the change. It also lists what worked before
  and does not any more. You find that list in the pull request under "What
  changes for your users".

When no failing test can be written, the fix says so, and Kestiro never merges
it by itself.

## The pull request

`kestiro fix open <fix>`, or **Open a pull request** in the console, sends the
branch to GitHub, GitLab, Bitbucket or Azure DevOps and opens a draft. Kestiro
never writes to your default branch or to a protected branch.

Connect the account in the console under Extensions, or set `GH_TOKEN`,
`GITLAB_TOKEN`, `BITBUCKET_TOKEN` or `AZURE_DEVOPS_EXT_PAT`. For your own
server also set its address: `KESTIRO_GITHUB_API_URL`, `KESTIRO_GITLAB_URL`,
`KESTIRO_BITBUCKET_API_URL` or `KESTIRO_AZURE_DEVOPS_URL`. A token is only ever
sent to the server you named.

## Package upgrades

`kestiro packages watch` and `kestiro coverage intel watch` look for new
advisories. When one is about a package you use, they open a finding and
prepare the smallest safe version, with the release notes and the breaking
changes they name. The automation level decides the rest: at "Act and tell me"
Kestiro opens the draft by itself, below that it only tells you. Add
`--no-upgrades` to only get the findings, and `kestiro fix upgrades` to do it
now.

## Merging

Kestiro merges nothing until you turn it on for a project, with
`kestiro fix rules` or **Rules for fixes** in the console. Even then it merges
only when every rule is met, the project's own checks passed, and nothing has
changed since the fix was tested. `kestiro fix show <fix>` lists each rule and
what is missing.

`kestiro fix undo <fix>`, or **Undo this fix**, takes a fix back. After a merge
it opens a pull request that puts the files back as they were.

## After the deploy

`kestiro fix deployed` runs the proofs again on what you deployed:

- on the running system, for flaws that were seen there. The system must be
  registered and proven to be yours, and production gets harmless requests only;
- on the deployed commit, in isolation, for flaws in code, packages and
  settings.

A finding becomes "Fixed in production" only when its check ran and did not show
the flaw. When the flaw is still there, the finding is open again.

The command ends with 0 when everything is fixed, 1 when a flaw is still there,
and 4 when something could not be checked, so a pipeline can stop on it.

**The first release is not out yet.** The pipelines below install a release. This
works from the first release on.

A pipeline has no findings of its own, so give it an export:

```sh
kestiro findings export --output kestiro-findings.json
```

GitHub Actions, after your deploy job:

```yaml
  check-deploy:
    needs: deploy
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - run: |
          curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh
          sh install-kestiro.sh
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"
      - run: kestiro fix deployed --commit "$GITHUB_SHA" --findings kestiro-findings.json
```

GitLab CI:

```yaml
check-deploy:
  stage: .post
  variables:
    GIT_DEPTH: "0"
  script:
    - curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh
    - sh install-kestiro.sh
    - export PATH="$HOME/.local/bin:$PATH"
    - kestiro fix deployed --commit "$CI_COMMIT_SHA" --findings kestiro-findings.json
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

Add `--target https://staging.example.com --env staging` to check a running
system as well.
