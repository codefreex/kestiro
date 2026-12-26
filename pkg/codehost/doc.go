// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package codehost groups the code-host integrations Kestiro uses to report
// findings where people review code:
//
//   - review builds one pull-request review (inline comments on changed
//     lines, neutralised text, a capped comment count) from a SARIF file and
//     the pull request's diff;
//   - githubapi is a small GitHub REST client that reads pull requests and
//     posts or replaces that review.
//
// The reusable GitHub Action in integrations/github-action calls these
// through `kestiro findings review-comments`. The tests in this folder run
// the Action's scripts end to end against local test servers.
package codehost
