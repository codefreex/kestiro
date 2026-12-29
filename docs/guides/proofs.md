# Confirmed findings and proofs

What the labels on a finding mean, how a proof is made, and how you can check it yourself.

Every finding says how sure Kestiro is.

| Label | Meaning |
| --- | --- |
| **Confirmed** | Kestiro made the flaw happen, and saved a signed proof |
| **Likely** | Two signals agree, for example a check and the review by a model |
| **Unconfirmed** | One signal |

A model saying that something is a flaw is never enough for Confirmed.

## How a proof is made

```sh
kestiro verify KST-12
```

For a flaw in code, a model writes a test that fails while the flaw exists. The test runs in isolation with the network off. When it shows the flaw, Kestiro runs it once more on a copy in which the program stops just before the reported line, to make sure that the test really goes through that line.

The whole way, with its limits, is in [How Kestiro reproduces findings](../reproducing-findings.md).

A scan does this by itself for the critical and high findings, for at most 10 findings and 30 minutes.

## When the flaw does not show

The finding is marked **Not reproduced**. That does not prove that there is no flaw, so read the reason. When the check could not run at all, nothing changes and the command ends with code 4.

## Findings that stay Likely

Settings of servers and cloud accounts cannot be shown on a copy of your project. For them Kestiro checks that the setting is still there, and the finding stays Likely.

A leaked key can be checked with the service it belongs to. That sends the key to that service, so it happens only when you ask:

```sh
kestiro verify KST-9 --live
```

## The proof file

The proof holds the test, its output and a fingerprint of each part, signed with the key of the computer that made it. If somebody changes it afterwards, the signature no longer fits. `kestiro findings show` tells you whether the proof of a finding still checks out.

## In Kestiro Cloud

```sh
kestiro verify KST-12 --upload
```

Kestiro Cloud checks the signature against the key of your linked computer. Only then does it show the finding as Confirmed. Otherwise it shows Likely.
