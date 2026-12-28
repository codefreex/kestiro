# Kestiro Protect for Ruby

Watches a Ruby app from the inside and stops attacks at the database, shell, file and web calls they reach.
For Ruby 3.0 or newer. No dependencies. Tried with Rails and Sinatra.

## Start

```sh
kestiro runtime receiver
kestiro runtime apps add shop --language ruby
```

The second command prints two settings. Set them and add the gem. It is not on RubyGems; it comes from the source of Kestiro,
put beside your app:

```sh
git clone --depth 1 https://github.com/codefreex/kestiro ../kestiro
bundle add kestiro-protect --path ../kestiro/sdks/ruby
export KESTIRO_APP_URL=... KESTIRO_APP_TOKEN=...
```

Rails starts it by itself. In any other Rack app, put this at the top of `config.ru`:

```ruby
require "kestiro/protect"
use Kestiro::Protect::Middleware
```

`Kestiro::Protect.user = id` names the signed-in user in the events of the request.

## How it decides

1. Each request is read once. Text that looks like an attack is recorded.
2. When the app then reaches a dangerous call, the library looks whether a value of the request changed the meaning of
   that call: another SQL statement, another shell command, a path outside the folder, an internal address. Only such a
   call is stopped. Text that merely looks like an attack never stops a call.

It checks: `pg`, `mysql2`, `sqlite3`, `tiny_tds` and what is built on them; `system`, `exec`, `spawn`, `IO.popen` and backticks; `File`, `IO` and `Dir`; `Net::HTTP`, Excon, Typhoeus and sockets; ERB, Haml and Slim; `Marshal` and YAML.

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

- Database gems that are not listed. Attacks through them are recorded, not stopped.
- Work that no request started, such as a Sidekiq job.
- So far tried on Linux only.

## Cost

Added time per request: the median of 400 to 600 requests to the same app with and without the library, in turns, with every
kind of call set to block.
The apps ran in containers on a shared Linux server with 4 processors that also did other work, on 25 December 2026.
Measure your own app before you rely on these numbers.

| App | Plain request | Request with a database query | 3 KB of JSON |
| --- | --- | --- | --- |
| Rails | 0.8 ms | 0.7 ms | 0.7 ms |
| Sinatra | 0.6 ms | 0.4 ms | 0.8 ms |

## Licence

Apache-2.0
