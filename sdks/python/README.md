# Kestiro Protect for Python

Watches a Python app from the inside and stops attacks at the database, shell, file and web calls they reach.
For Python 3.9 or newer. No dependencies. Tried with Django, Flask and FastAPI.

## Start

```sh
kestiro runtime receiver
kestiro runtime apps add shop --language python
```

The second command prints two settings. Set them, and start the library before the rest of the app loads. The library is
not on PyPI; it comes from the source of Kestiro, put beside your app:

```sh
git clone --depth 1 https://github.com/codefreex/kestiro ../kestiro
pip install ../kestiro/sdks/python
export KESTIRO_APP_URL=... KESTIRO_APP_TOKEN=...
```

```python
import kestiro_protect
kestiro_protect.protect()  # before your app is imported
```

Django, Flask, FastAPI and Starlette are recognised by themselves. Wrap any other app with `kestiro_protect.wsgi(app)`
or `kestiro_protect.asgi(app)`. `kestiro_protect.set_user(id)` names the signed-in user in the events of the request.

## How it decides

1. Each request is read once. Text that looks like an attack is recorded.
2. When the app then reaches a dangerous call, the library looks whether a value of the request changed the meaning of
   that call: another SQL statement, another shell command, a path outside the folder, an internal address. Only such a
   call is stopped. Text that merely looks like an attack never stops a call.

It checks: `sqlite3`, `aiosqlite`, `psycopg`, `psycopg2`, `asyncpg`, PyMySQL, `mysqlclient`, MySQL Connector and every driver under SQLAlchemy; `subprocess` and `os.system`; `open` and `os`; sockets, `http.client`, `requests`, `httpx`, `aiohttp`; Jinja, Django and Mako templates; `pickle` and `yaml`.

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
- Extensions in C that open files or connections by themselves.
- Work that no request started, such as a Celery worker.

## Cost

Added time per request: the median of 400 to 600 requests to the same app with and without the library, in turns, with every
kind of call set to block.
The apps ran in containers on a shared Linux server with 4 processors that also did other work, on 25 December 2026.
Measure your own app before you rely on these numbers.

| App | Plain request | Request with a database query | 3 KB of JSON |
| --- | --- | --- | --- |
| Flask | 0.4 ms | 0.3 ms | 0.5 ms |
| Django | 0.3 ms | 0.6 ms | 0.7 ms |
| FastAPI | 0.3 ms | 0.4 ms | 0.5 ms |

## Licence

Apache-2.0
