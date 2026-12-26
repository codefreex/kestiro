# Kestiro Protect for Go

Watches a Go app from the inside and stops attacks at the database, shell, file and web calls they reach.
No dependencies. Works with `net/http` and every router built on it.

## Start

```sh
kestiro runtime receiver
kestiro runtime apps add shop --language go
```

The second command prints two settings. Go programs cannot be watched from outside, so the calls are made through the
library:

```sh
go get github.com/codefreex/kestiro/sdks/go
export KESTIRO_APP_URL=... KESTIRO_APP_TOKEN=...
```

```go
p, err := protect.New(protect.Options{}) // reads KESTIRO_APP_URL and KESTIRO_APP_TOKEN
db, err := p.Open("postgres", dsn, "postgres")
http.ListenAndServe(addr, p.Middleware(mux))
```

| Instead of | Use |
| --- | --- |
| `sql.Open` | `p.Open` |
| `exec.CommandContext` | `p.Command` |
| `os.OpenFile`, `os.ReadFile`, `os.WriteFile`, `os.Remove` | `p.OpenFile`, `p.ReadFile`, `p.WriteFile`, `p.Remove` |
| `http.DefaultTransport` | `p.Transport(nil)` |
| `template.New(name).Parse(text)` | `p.ParseText(ctx, name, text)`, `p.ParseHTML(ctx, name, text)` |

Give each of them the context of the request, `r.Context()`. `p.Check` checks any other call.

## How it decides

1. Each request is read once. Text that looks like an attack is recorded.
2. When the app then reaches a dangerous call, the library looks whether a value of the request changed the meaning of
   that call: another SQL statement, another shell command, a path outside the folder, an internal address. Only such a
   call is stopped. Text that merely looks like an attack never stops a call.

It checks: the calls in the table above.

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

- Calls that are not made through the library, also those inside packages you use. Requests are still checked.

## Cost

Added time per request: the median of 400 to 600 requests to the same app with and without the library, in turns, with every
kind of call set to block.
The apps ran in containers on a shared Linux server with 4 processors that also did other work, on 25 December 2026.
Measure your own app before you rely on these numbers.

| App | Plain request | Request with a database query | 3 KB of JSON |
| --- | --- | --- | --- |
| net/http | under 0.1 ms | under 0.1 ms | 0.2 ms |

## Licence

Apache-2.0
