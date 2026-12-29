# AI credits and your own keys

Choose the model that does the work, use your own key or prepaid credits, and set limits.

The pattern checks, Guard, Recovery and Stop agents need no model. The model review, proofs, fixes and threads do.

## Your own key

```sh
kestiro models connect anthropic
kestiro models test
```

You type the key when you are asked. It is kept in the keychain of your system, never in plain text, and never taken from the command line.

Kestiro works with Anthropic, OpenAI, Google and Mistral, and with every server that speaks the same language as OpenAI's, such as Ollama, vLLM or llama.cpp:

```sh
kestiro models connect ollama
```

In a build, use the variable that your provider uses, for example `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`.

With your own key, your provider bills you. Kestiro charges nothing for it.

## Which model does what

```sh
kestiro models list
kestiro models set default <provider:model>
kestiro models set verifier <provider:model>
```

Set a verifier from another maker. Kestiro uses it to check the work of the first one, so that no model grades its own work.

## Limits on your computer

Each command may spend 5 US dollars unless you say otherwise with `--budget`. Scans, proofs, fixes and threads show the cost before they start when you add `--plan`.

## Kestiro AI credits

An organization in Kestiro Cloud can buy credits instead of using a key. Open **Settings > AI credits**.

- Credits are paid in advance. When they are used up, requests are refused. You never get a bill for more.
- You can set a budget for each month, and limits for a member or a team.
- Credits that are part of a plan end with the month. Credits that you bought do not.
- You choose the model for each task from the models offered there, with their prices.

To use the credits with the program on your computer:

```sh
kestiro cloud login
kestiro models connect kestiro-cloud
```

Stop agents, approvals, the audit log and exports never depend on credits.

## What a model sees

Passwords, keys and personal data are masked before a request leaves, where Kestiro recognises them. For requests that are paid with credits, Kestiro keeps totals such as the model, the size and the price, not the text. What is kept of a thread, and who can read it, is in [Threads](threads.md).
