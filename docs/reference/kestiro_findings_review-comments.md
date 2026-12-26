# kestiro findings review-comments

Turn a SARIF report into one pull request review with inline comments

```text
Build one GitHub pull request review from a SARIF report: an inline comment for each new finding
on a line the pull request adds, most severe first, at most --max comments (the rest are counted in
the review's summary). Findings already in --baseline are left out.

Text from the report is made safe before it is posted: links, images, HTML, @mentions and issue
references are removed or defused, and each comment is kept short.

By default nothing is posted: the review is printed, or written to --payload-out. Posting a review is
an outward action, so it needs --post and an automation level of "Act and tell me" or higher
(--level). Below that, Kestiro refuses to post (exit code 3) and still writes --payload-out. When it
posts, it replaces its own earlier review on the same pull request.

The repository and pull request come from the flags, else from the GitHub Actions environment
(GITHUB_REPOSITORY and the pull_request event), else from the git remote. The changed lines come
from --diff, else from GitHub. The token is read from GH_TOKEN or GITHUB_TOKEN (or the key saved with
kestiro fix connect-github) and is never printed.

Usage:
  kestiro findings review-comments [flags]

Examples:
  kestiro findings review-comments --sarif kestiro.sarif --diff pr.diff --payload-out review.json
  kestiro findings review-comments --sarif kestiro.sarif --repo acme/app --pr 42
  kestiro findings review-comments --sarif kestiro.sarif --pr 42 --post --level "act and tell me"

Flags:
      --api-url string       GitHub API address (default: GITHUB_API_URL, then https://api.github.com)
      --baseline string      SARIF report of findings that already existed; they get no comment
      --commit string        head commit of the pull request (default: from the event or from GitHub)
      --diff string          unified diff of the pull request (default: read the changed files from GitHub)
      --level string         automation level: watch only, suggest, ask first, act and tell me or fully automatic (default "suggest")
      --max int              most inline comments in the review; the worst findings are kept (default 50)
      --payload-out string   write the review as JSON to this file
      --post                 post the review to the pull request (needs the automation level "Act and tell me" or higher)
      --pr int               pull request number (default: from the GitHub Actions pull_request event)
      --repo string          repository as owner/name (default: GITHUB_REPOSITORY, then the git remote)
      --sarif string         SARIF 2.1.0 report to turn into a review (required)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro findings](kestiro_findings.md).
