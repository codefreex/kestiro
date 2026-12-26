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

The free program is meant for one person: your own coding agents, your own
computer and repositories, and one test system for Recovery. **Running it for
production agents or production databases needs a plan or a self-hosted licence.**
You are asked to keep to that; the program does not enforce it. When something is
marked as production it prints a note and carries on. Guard, Recovery and Stop
agents behave exactly the same with and without a plan, also when a payment fails
or a licence ends.

Kestiro Cloud adds what a team needs around the program: shared approvals and
policies, phone approvals, single sign-on, roles, longer history, hosted runs and
support. It is a separate product with its own code, and nothing in this folder
uses that code.
