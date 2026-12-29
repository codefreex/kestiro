# Security policy

Kestiro Copyright 2026.

**Report a vulnerability to [security@kestiro.io](mailto:security@kestiro.io).** Please do not open a public issue for it. You may stay anonymous.

Say what you found (version, file or command), the shortest steps to see it, and what someone could do with it.

| Step | When |
| --- | --- |
| A person confirms we received your report | within 2 business days |
| We say whether we could reproduce it and how serious it is | within 5 business days |
| We keep you informed | at least every 14 days |
| Fix | critical: we aim for 7 days; others: 90 days |

We ask for up to 90 days before you publish. We credit you in the advisory if you want. We do not pay rewards yet.

**Safe harbour.** If you act in good faith (only accounts and data that are yours, stop at the first proof, no damage), we treat your research as authorized and take no legal action. The full text is on [Report a vulnerability](https://kestiro.io/responsible-disclosure).

Only the current release gets fixes: `kestiro update --check`. Until the first release, fixes go to the main branch.

## Is this download really from Kestiro?

Every release has `checksums.txt` and its signature `checksums.txt.sig`. The install scripts and `kestiro update` refuse anything the Kestiro release key did not sign. The public key is in [`pkg/pubkeys`](pkg/pubkeys) and at `/.well-known/kestiro-evidence-keys.json` on Kestiro Cloud. The README shows how to check a file by hand.
