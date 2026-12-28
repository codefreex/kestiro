# Kestiro Protect for Node.js

Watches a Node.js app from the inside and stops attacks at the database, shell, file and web calls they reach.
For Node.js 18.19 or newer. No dependencies. Tried with Express, Fastify, NestJS and Next.js.

## Start

```sh
kestiro runtime receiver
kestiro runtime apps add shop --language node
```

The second command prints two settings. Set them, and start the app with one more flag. The library is not on npm; it comes from the source of
Kestiro, put beside your app:

```sh
git clone --depth 1 https://github.com/codefreex/kestiro ../kestiro
npm install ../kestiro/sdks/node
export KESTIRO_APP_URL=... KESTIRO_APP_TOKEN=...
node --require @kestiro/protect/register server.js
```

Next.js puts packages into its own build, where nobody can watch them, so it needs one line in `next.config.js`:

```js
module.exports = require('@kestiro/protect/next')({ /* your settings */ })
```

and `NODE_OPTIONS="--require @kestiro/protect/register" next start`. Middleware on the edge runtime is not covered.

`require('@kestiro/protect').setUser(id)` names the signed-in user in the events of the request.

## How it decides

1. Each request is read once. Text that looks like an attack is recorded.
2. When the app then reaches a dangerous call, the library looks whether a value of the request changed the meaning of
   that call: another SQL statement, another shell command, a path outside the folder, an internal address. Only such a
   call is stopped. Text that merely looks like an attack never stops a call.

It checks: `pg`, `postgres`, `mysql2`, `mysql`, `sqlite3`, `better-sqlite3`, `node:sqlite`, `tedious`, `oracledb` and libraries built on them; `child_process`; `fs`; `http`, `https`, `fetch`; EJS, Pug, Handlebars, Nunjucks and Lodash templates; `node-serialize` and `js-yaml`.

A stopped request gets the answer 403 with a reference number, which is also in `kestiro runtime events`.

## Modes

The library starts in watch-only mode: it records and stops nothing. Change the mode at any time, without a restart:

```sh
kestiro runtime mode block --call sql                    # one kind of call, in every connected app
kestiro runtime mode monitor --call sql --route /search  # and one route apart
kestiro runtime apps mode shop block                     # everything, in this app only
```

A change that protects less asks for your passphrase in the terminal, so an agent cannot make it.
`kestiro guard kill` (Stop agents) and the off switch reach the app in under a second.

## When Kestiro cannot be reached

The app goes on, with the last signed settings: what was stopped before is still stopped. With
`kestiro runtime layers set app --when-away monitor` the library only records after a minute without contact.
With `KESTIRO_APP_CACHE` the settings also survive a restart of the app.

| Setting | Meaning |
| --- | --- |
| `KESTIRO_APP_URL` | Where `kestiro runtime receiver` listens |
| `KESTIRO_APP_TOKEN` | The key of this app |
| `KESTIRO_APP_MODE` | `monitor` or `block` until the first settings arrive |
| `KESTIRO_APP_CACHE` | A file for the last signed settings |
| `KESTIRO_APP_PROTECT=off` | Starts the app without the library |

## What it does not cover

- Database drivers that are not listed. Attacks through them are recorded, not stopped.
- Deno, Bun and edge runtimes.
- Work that no request started, such as a queue worker, unless it handles a request.

## Cost

Added time per request: the median of 400 to 600 requests to the same app with and without the library, in turns, with every
kind of call set to block.
The apps ran in containers on a shared Linux server with 4 processors that also did other work, on 25 December 2026.
Measure your own app before you rely on these numbers.

| App | Plain request | Request with a database query | 3 KB of JSON |
| --- | --- | --- | --- |
| Express | 0.4 ms | 0.5 ms | 0.8 ms |
| Fastify | 0.2 ms | 0.5 ms | 0.6 ms |
| NestJS | 0.5 ms | 0.3 ms | 0.7 ms |
| Next.js | 0.5 ms | 0.4 ms | 1.0 ms |

## Licence

Apache-2.0
