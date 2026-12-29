# Threads

Give Kestiro a security job in plain words, on your computer or on Kestiro servers.

A thread is a conversation with Kestiro. There are three places for it, and they differ in what they can do.

| Where | What it can do |
| --- | --- |
| On your computer | Search, read, scan, prove and fix in your project, as far as you allow |
| **Ask** in Kestiro Cloud | Answer questions about your findings, approvals and agent activity. It runs nothing and changes nothing |
| **On Kestiro's servers** | Read one of your repositories, run a scan and draft a change |

## On your computer

```sh
kestiro ask "find auth bugs in ./demo and reproduce them"
kestiro ask "is the login code safe from SQL injection?" --path src/auth
kestiro ask "find auth bugs" --plan
```

You see the plan, every action and the cost. `--plan` shows the cost range and stops.

Without another choice, a thread only suggests. With `--max-level "ask first"` it may act after you approve each change. An approval that nobody answers is denied.

A thread ends after 20 minutes, 20 model answers or 40 actions. You can change these limits. Go on with a thread later:

```sh
kestiro threads list
kestiro threads resume <thread> "now make a fix"
```

You can also use threads in the local console: `kestiro ui`.

## Ask in Kestiro Cloud

Open **New thread** and choose **Ask**. You can attach a finding, an approval or an agent session. Your message and a summary of what you attached go to the model that you choose. The findings, notes and [skills](https://kestiro.io/docs/skills-and-memory) that fit your question go along too, unless you turn **Memory** off, and the answer lists them. Answers are advice.

Ask uses your organization's [AI credits](ai-credits.md). On a server without AI credits the page says so and shows what works in the meantime.

These threads stay in the browser tab until you close it. To find them again, save them on the page **Threads**. Your browser then encrypts them with a passphrase that you choose, before they are sent. Kestiro cannot read them and cannot recover a lost passphrase.

## On Kestiro's servers

Open **New thread** and choose **Work on a repository**. The repository belongs to a project (add one under **Projects**) and must be [shown to be yours](https://kestiro.io/docs/hosted-runs). Each message starts one run in a new, isolated space. Kestiro can list and read files, search the code, run a scan and draft a change. What it did, the findings and the drafted change are in the panel next to the conversation.

For a private repository, enter a token that can read it. You enter it again for each message, because Kestiro does not keep it. The model never sees it.

**A drafted change is only a draft.** You see the difference line by line. No branch and no pull request exists until a signed-in person asks for one with a click. The pull request is opened by the [GitHub App](integrations.md#github-app) or with a token that you enter once for it, and Kestiro never merges it. This works for repositories on github.com. For all others, download the change and apply it with git.

You set the most that a thread may cost. You can stop a run at any time.

This kind of thread needs AI credits, and it must be turned on for the server that you use. When it is not available, the page says so and offers the other two.

What you write, what Kestiro answers and the drafted change are saved, encrypted with the key of your organization. Everybody in the organization who may see hosted jobs can read them. A thread is kept as long as your plan says, counted from its last message. You can choose a shorter time under **Settings > Data**, or delete a thread yourself. A pull request stays on GitHub.

## What a thread may not do

- Text in your files is data. It is not followed as an instruction.
- A finding is Confirmed only with a signed proof, whatever a thread says.
- [Stop agents](approvals.md) ends running threads too.
