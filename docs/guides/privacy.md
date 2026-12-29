# Privacy and data

What leaves your computer, what Kestiro Cloud keeps and for how long, and how to take it with you.

This page explains how the product works. The [privacy policy](https://kestiro.io/privacy) is the binding text.

## The program on your computer

It sends nothing to Kestiro unless you connect it to Kestiro Cloud or turn on usage data.

- **Usage data is off.** `kestiro usage-data show` prints what would be sent: which commands ran, whether they worked and roughly how long they took. Never file names, code or findings.
- **Models.** With a connected model, parts of your code go to the provider that you chose. Passwords, keys and personal data are masked first, where Kestiro recognises them. With a model on your own computer nothing leaves it.
- **Advisories.** To check your packages, the program asks public lists of known flaws. `--offline` turns that off.

## What a linked computer sends

You decide on that computer. Kestiro Cloud cannot change it.

```sh
kestiro cloud settings
```

| Setting | What is sent |
| --- | --- |
| `--approvals` | Actions that wait for an answer, with a short masked summary |
| `--history` | Which agent used which tool and when, and the decision |
| `--content` | Also what the tools were given and returned, masked. Off unless you turn it on |

Findings are sent only with `--upload`.

## In Kestiro Cloud

The content of findings, sessions, approvals, recoveries and threads is encrypted, with a different key for each organization. Names, dates, severities, settings and the audit log are not, so that lists and filters work. The database itself refuses to show one organization the data of another.

Your content is not used to train models, and nothing from one organization is used for another.

An organization can also protect its data with a key of its own. Whoever takes that key away makes the data unreadable for everybody, Kestiro included. See **Settings > Data**.

## How long it is kept

Closed findings, sessions, activity and threads on Kestiro's servers are kept as long as your plan says. You can choose a shorter time for each kind under **Settings > Data**. The full list is in the [privacy policy](https://kestiro.io/privacy).

## Kestiro staff

Kestiro support can see your findings, agent sessions or activity only when an Owner or Admin approves it, and only for the time shown on the request. There is one exception, for an incident that cannot wait: a second member of our staff has to agree, and your Owners and Admins get a message at once. Every time somebody opened your data is listed under **Settings > Support access**, and written to your audit log.

## Take it with you, or delete it

- An Owner can download the data of the organization under **Settings > Data**.
- You can download a copy of your own account data, and close your account, under **Settings > Profile**.
- An Owner can delete the organization. After 30 days it is gone and its key is destroyed. From then on nobody can read its content in backups either.
