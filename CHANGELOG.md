# Changes

What is new in each release, newest first. Versions follow
[Semantic Versioning](https://semver.org): before 1.0, a minor version may change
how a command works, and this page says so.

## 0.1.1 (30 December 2026)

Fixes. Nothing has to change on your side. Update with `kestiro update`, or read
the [notes of the release](https://github.com/codefreex/kestiro/releases/tag/v0.1.1).

- `kestiro ui`: **Open** on a finding of a thread opens that finding, also when its
  short number is used in two projects.
- `kestiro ui`: browsers no longer fill a saved password into a field for a token.
- `kestiro ui`: the 3D code map fits narrow windows, comments in dark code blocks are
  easier to read, and rows of tabs show no scroll control on Windows.
- Kestiro is on npm: `npm install -g kestiro`.
- Each release is also a container image, `ghcr.io/codefreex/kestiro`. Every user in it
  can write to `/tmp`.

## 0.1.0 (29 December 2026)

The first release. [Install it](README.md#install), or read the
[notes of the release](https://github.com/codefreex/kestiro/releases/tag/v0.1.0).

**Find**

- `kestiro scan`: checks of code, secrets, packages, configuration, build files,
  AI features, agent settings, front ends, and WordPress and Shopify code. Reports
  in Markdown, HTML, JSON, SARIF, CSV, PDF and Word.
- `kestiro sbom`: list of parts in CycloneDX or SPDX, and licences.
- `kestiro mcp audit`: MCP servers, permissions and hooks of coding agents.

**Prove and fix**

- `kestiro verify`: reproduces a finding in isolation and signs the proof.
- `kestiro fix`: writes a fix, runs your tests on it and opens a draft pull request.

**Guard AI agents**

- `kestiro guard`: hooks for coding agents, a proxy and a gateway for MCP and HTTP
  tools, a database proxy, policies, approvals, recorded sessions and Stop agents.
- `kestiro alerts`: Slack, Microsoft Teams, Discord, email, PagerDuty, signed
  webhooks and this computer.

**Undo**

- `kestiro undo` for files, and `kestiro recover` for databases, stores, WordPress
  sites, Stripe accounts and object storage.

**Also part of it**

- `kestiro ui`, the console on your own computer.
- `kestiro ci init` for GitHub, GitLab and Bitbucket, and a GitHub Action.
- In this repository: an extension for VS Code, and libraries for Node, Python, PHP,
  Go, Java, .NET and Ruby. They are not in any package store yet.
