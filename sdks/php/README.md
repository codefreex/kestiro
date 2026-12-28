# Kestiro Protect for PHP

Watches a PHP app from the inside and stops attacks at the database, shell, file and web calls they reach.
For PHP 8.0 or newer with the `tokenizer` extension. Tried with plain PHP, Laravel and WordPress.

## Start

```sh
kestiro runtime receiver
kestiro runtime apps add shop --language php
```

The second command prints two settings. Copy the library to the server. It is not on Packagist; it comes from the source
of Kestiro, put beside your app:

```sh
git clone --depth 1 https://github.com/codefreex/kestiro ../kestiro
cp -R ../kestiro/sdks/php /opt/kestiro-php
```

Then name its start file in `php.ini`, or in `.user.ini` next to `index.php`:

```ini
auto_prepend_file = /opt/kestiro-php/register.php
```

Set `KESTIRO_APP_URL` and `KESTIRO_APP_TOKEN` in the environment of PHP. Nothing in the app changes: the library adds its
checks while PHP loads your files. A file that would not be valid with them is loaded as it is.

**WordPress** can also use `wordpress/kestiro-protect.php` as a plugin, without `php.ini`. Copy it and the `src` folder to
`wp-content/mu-plugins`, and put the two settings in `wp-config.php` with `define()`. The plugin alone checks requests,
database statements and web requests; with `auto_prepend_file` the other calls are checked as well.

## How it decides

1. Each request is read once. Text that looks like an attack is recorded.
2. When the app then reaches a dangerous call, the library looks whether a value of the request changed the meaning of
   that call: another SQL statement, another shell command, a path outside the folder, an internal address. Only such a
   call is stopped. Text that merely looks like an attack never stops a call.

It checks: PDO, `mysqli`, `pg_*`, `sqlsrv_*`, ODBC, Oracle and SQLite; `exec`, `shell_exec`, `proc_open`, `system`, `passthru` and backticks; file functions and `include`; cURL and streams; templates that Twig or Blade get as text; `unserialize` and YAML.

A stopped request gets the answer 403 with a reference number, which is also in `kestiro runtime events`.

## Modes

The library starts in watch-only mode: it records and stops nothing. Change the mode at any time, without a restart:

```sh
kestiro runtime mode block --call sql                    # one kind of call, in every connected app
kestiro runtime mode monitor --call sql --route /search  # and one route apart
kestiro runtime apps mode shop block                     # everything, in this app only
```

A change that protects less asks for your passphrase in the terminal, so an agent cannot make it.
`kestiro guard kill` (Stop agents) and the off switch reach the app in under a second. PHP has nothing that waits in the
background, so the library asks for new settings while requests come in.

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

- Database extensions that are not listed. Attacks through them are recorded, not stopped.
- PHP code that a request puts into `eval`.
- Command line scripts.

## Cost

Added time per request: the median of 400 to 600 requests to the same app with and without the library, in turns, with every
kind of call set to block.
The apps ran in containers on a shared Linux server with 4 processors that also did other work, on 25 December 2026.
Measure your own app before you rely on these numbers.

| App | Plain request | Request with a database query | 3 KB of JSON |
| --- | --- | --- | --- |
| Plain PHP | 0.9 ms | 1.6 ms | 1.1 ms |
| Laravel | 4.3 ms | 5.4 ms | 6.2 ms |
| WordPress | 7.0 ms | 7.7 ms | 8.2 ms |

## Licence

Apache-2.0
