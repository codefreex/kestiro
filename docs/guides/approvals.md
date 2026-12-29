# Approvals and Stop agents

Answer the actions that wait for a person, on your computer, phone or in Slack, and stop agents at once.

## Approvals

When an agent wants to do more than it may do alone, the action waits for a person. **Nobody answering means no**: the request is denied when its time is over.

```sh
kestiro guard approvals
kestiro guard approvals approve <request>
kestiro guard approvals deny <request>
```

Approving needs a real terminal, so an agent that runs commands for you cannot approve its own actions.

You can also answer in the local console, and with a linked computer in Kestiro Cloud, on a phone or in Slack. Kestiro Cloud also sends the members who may answer an [email](integrations.md) with a link to the request.

### Phones

In Kestiro Cloud, open **Settings > Notifications**, make a code for the phone and enter it there. The code works once and for 10 minutes. On an iPhone or iPad, first add Kestiro to the Home Screen, because only then can it show notifications.

### Important actions

Applying a recovery, moving money, changing a key, merging a fix and lifting a stop need more than a click: a fingerprint, face or PIN in the console, a passphrase in the terminal, or a phone that your computer trusts.

```sh
kestiro guard devices add
kestiro cloud phones trust <code>
```

## Stop agents

One command stops every agent on a computer:

```sh
kestiro guard kill --all
```

You can also stop one agent or a team:

```sh
kestiro guard kill --agent billing-bot --reason "refunds look wrong"
kestiro guard kill --team finance
```

Guard refuses every new action of the stopped agents within a second. What is already running may finish. Add `--hard` to close open connections as well.

In Kestiro Cloud, hold **Stop agents** for one second. The stop goes to every linked computer that is online, and to the others as soon as they are back. A paired phone can do the same.

Stopping works on every plan, also when a payment failed.

## Resume

A stop stays until somebody lifts it and says why. The reason is recorded.

```sh
kestiro guard resume --agent billing-bot --reason "refund rule fixed and tested"
```
