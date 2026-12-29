# Fixing

How Kestiro writes and tests a fix, which rules decide what may happen, and what stays your decision.

```sh
kestiro fix KST-12
```

This makes a branch `kestiro/fix-KST-12`, writes a fix, tests it and opens a draft pull request. With `--no-pr` the fix stays on a local branch.

## What happens

1. Kestiro looks for the cause of the flaw.
2. It writes a test that fails while the flaw exists.
3. It writes several fixes. Three is the usual number; change it with `--candidates`.
4. Each fix runs your build and your tests in an isolated container.
5. A model of another maker reviews the ones that pass, and the best one is kept.

A fix that changes a test you already have is not used.

## See the cost first

```sh
kestiro fix KST-12 --plan
```

If a fix is interrupted, run the same command again. It goes on where it stopped, and you do not pay twice for what was already written.

## What Kestiro never does

- It never writes to your default branch or to a protected branch.
- It merges nothing, until you turn that on for a project and set the rules.
- When no failing test could be written, the fix says so, and it is never merged by itself.

## Pull requests

Kestiro works with GitHub, GitLab, Bitbucket and Azure DevOps. Connect the account in the local console under Extensions, or see [Integrations](integrations.md).

To open the pull request later:

```sh
kestiro fix KST-12 --no-pr
kestiro fix show KST-12
kestiro fix open KST-12
```

`kestiro fix open` says which repository and which account it uses, and asks first.

## After the merge

[From a fix to production](../fixes-and-deploys.md) explains merging by rules, taking a fix back, and running the proof again on what you deployed.

## How much Kestiro may do alone

| Level | What it means |
| --- | --- |
| Watch only | Records and shows |
| Suggest | Prepares, and does nothing |
| Ask first | Acts after a person approves |
| Act and tell me | Acts within your rules and reports |
| Fully automatic | Acts within your rules |

Some things always need a person, on every level: for example writing a recovery, or moving money.
