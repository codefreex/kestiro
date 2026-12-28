# What is free, and stays free

Everything in this folder is the open-source `kestiro` program under the Apache
License 2.0. It has no licence key, no account requirement and no feature that
waits for a payment. The list below can grow. Nothing on it will be put behind a
plan in a later version; `TestREQ_GAP003_FreeFeaturesStayFree` stops a release
that would try.

<!-- features: one line per feature, "name: folders that make it" -->

| Free feature | Made by |
| --- | --- |
| Scan code, dependencies, secrets, configuration and AI tooling | `pkg/scan`, `pkg/sbom`, `pkg/mcpaudit` |
| Prove findings and write the signed evidence | `pkg/verify`, `pkg/sandbox`, `pkg/evidence` |
| Fix findings and open the pull request | `pkg/fix`, `pkg/codehost` |
| Tests of your own registered systems and models | `pkg/pentest`, `pkg/redteam` |
| Guard: policies, hooks, gateway, database proxy, Stop agents | `pkg/guard`, `pkg/hooks`, `pkg/gateway`, `pkg/dbproxy`, `pkg/budget` |
| Approvals, with your own Slack and email alerts | `pkg/approvals`, `pkg/notify` |
| Recovery: change history, undo, checks after an undo | `pkg/rewind`, `pkg/incident` |
| Coverage, tripwires and advisory data, online or offline | `pkg/dome`, `pkg/canary`, `pkg/ti`, `pkg/offline` |
| Models: your own keys, local models, or none | `pkg/router` |
| The console on your own computer | `internal/api`, `web/console` |
| Reports, updates, and removing Kestiro again | `pkg/report`, `pkg/update` |

## What a plan is for

**This program is free for every use, production included. No plan is required**,
whatever the number of people, agents, computers or databases. The Apache License
2.0 says what you may do with it, and this page takes nothing away from that.

Kestiro Cloud is a separate product with its own code, and nothing in this folder
uses that code. A plan of Kestiro Cloud adds what a team often wants around the
program: support, shared approvals and policies, phone approvals, single sign-on,
roles, longer history and hosted runs. If you run Kestiro in production you are
welcome to have a look at it. When something is marked as production, the program
prints a short note that says so and carries on. Guard, Recovery and Stop agents
behave exactly the same with and without a plan.
