# kestiro routes

List every route of an application and who can call it

```text
Reads the code and lists the addresses an application answers on, with the checks a request passes
first: nobody, a signed-in user, a role, or only the owner of the record. Works for Express, Fastify,
NestJS, Next.js, Django, Flask, FastAPI, Spring, ASP.NET, Laravel, Symfony, WordPress, Rails, Go,
GraphQL and tRPC.

The list comes from the code alone and nothing is called, so a check in a gateway in front of the
application does not show here. kestiro scan uses the same list to find routes that forget a check.

Usage:
  kestiro routes [path] [flags]

Examples:
  kestiro routes
  kestiro routes --open
  kestiro routes --open --write
  kestiro routes ./api --json

Flags:
      --open    only routes that answer without a sign-in
      --write   only routes that change stored data

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro](kestiro.md).
