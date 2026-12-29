# Integrations

Connect Kestiro to GitHub, GitLab, your builds, Slack, phones and your own tools.

## Scan in your builds

**The first release is not out yet.** The build files of this section and the next one work from the first release on, because the build installs a release.

```sh
kestiro ci init
```

This writes the build file for GitHub, GitLab or Bitbucket, whichever your repository uses. It scans every pull request and every push to the default branch, and fails on high and critical findings that are Likely, Confirmed or reached by untrusted input. See [Scanning](scanning.md) for what counts. On GitHub the results go to code scanning.

```sh
kestiro ci init --provider github --fail-on critical
kestiro ci init --provider gitlab --print
```

`--print` shows the file and writes nothing. A file of yours is never changed without `--force`.

## Send results from a build to Kestiro Cloud

There are two ways.

**Without a stored key.** Open **Settings > Build sign-in** and allow a repository. GitHub or GitLab then tells Kestiro which build is running, and the build gets a token that works for 15 minutes. The page shows a complete file to copy.

**With an access key.** Make one under **Settings > API tokens**, save it as a secret of the repository, and add a step:

```yaml
- name: Kestiro scan
  run: kestiro scan --upload
  env:
    KESTIRO_TOKEN: ${{ secrets.KESTIRO_TOKEN }}
```

## Pull requests from fixes

Kestiro opens pull requests at GitHub, GitLab, Bitbucket and Azure DevOps. Connect the account on your computer:

```sh
kestiro connect github
kestiro connect
```

The second command lists all services and shows which ones are connected. A token stays in the keychain of your computer. It is only sent to the service it belongs to.

In a build, set `GH_TOKEN`, `GITLAB_TOKEN`, `BITBUCKET_TOKEN` or `AZURE_DEVOPS_EXT_PAT`. For your own server also set its address, as [From a fix to production](../fixes-and-deploys.md) describes.

## GitHub App

Under **Settings > Integrations** an Owner or Admin can connect the Kestiro GitHub App. You choose the account and the repositories on GitHub. Pull requests there get a comment from Kestiro, and people in your organization can open a pull request from a change that Kestiro drafted in a [thread](threads.md). The App may not change files in `.github/workflows`.

## Slack

Approval requests, stops and critical findings can go to a channel in Slack. There are two ways in Kestiro Cloud:

- **The Kestiro app for Slack.** You approve, deny and stop agents in Slack. Each person links their own Slack account once.
- **An incoming webhook address**, under **Settings > Notifications**. The messages are the same, and their buttons open Kestiro, where you answer.

The app must be set up for the server that you use. When it is not, **Settings > Integrations** and the price page say so.

**With the program on your computer** there are two kinds of channel:

| Channel | What people can do in Slack |
| --- | --- |
| `slack`, an incoming webhook | Read the alert. A webhook cannot take an answer. While the local console runs, or when the computer is linked to Kestiro Cloud, the message links to the page where you answer |
| `slack-app`, a Slack app of your own | Approve, deny and stop agents with buttons |

```sh
kestiro alerts add slack
kestiro alerts add slack-app --slack-channel "#security"
kestiro alerts people add ada --slack-member U0123ABCD
```

Only people on the list of approvers can answer, and the last command puts somebody there with their Slack member id. An action that needs a fingerprint, passphrase or trusted phone can be denied in Slack, but not approved.

## Phones

Pair a phone to answer approvals and to stop agents. See [Approvals and Stop agents](approvals.md).

## Email

Kestiro Cloud also sends approval requests, stops and new critical findings by email. Each email goes only to members who may see or answer what it is about. It holds a short summary and a link to Kestiro. What an agent wrote stands in quotation marks, and web addresses in it are broken on purpose, like `example[.]com`, so that nobody clicks on one. Nobody can approve from an email.

The first event is sent at once. What follows soon after comes together in one email:

| About | Time between two emails to one person |
| --- | --- |
| Approval requests | 3 minutes at first. While requests keep coming it grows to 10 minutes, 30 minutes and 1 hour. After 2 hours without an email it is 3 minutes again |
| Stops | 3 minutes |
| New critical findings | 1 hour |

A request that is answered or runs out before its email can go out gets no email. If your agents ask often, use a phone or Slack as well.

An Owner, Admin or Security member turns these emails on or off for everybody under **Settings > Notifications > Emails**. Each member can stop one kind of email with the link at its end.

## Alerts from your computer

The program on your computer can send alerts to Slack, Microsoft Teams, Discord, email, PagerDuty, web addresses of yours, and to the screen of this computer:

```sh
kestiro alerts add teams
kestiro alerts add email --host smtp.example.com --from kestiro@example.com --to security@example.com
kestiro alerts list
kestiro alerts test <id>
```

Alerts are sent while `kestiro ui` or `kestiro alerts run` is running, and when a check inside a coding agent has something to say.

## Webhooks

Under **Settings > Webhooks** you can have messages sent to your own tools. They are signed in the way of [Standard Webhooks](https://www.standardwebhooks.com), with the headers `webhook-id`, `webhook-timestamp` and `webhook-signature`. Check the signature before you use a message.

## Findings from other scanners

```sh
kestiro findings import <file>
```

This reads SARIF, and the reports of Nuclei, GitHub, Dependabot, Snyk, Trivy and others.
