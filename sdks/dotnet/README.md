# Kestiro Protect for .NET

Watches an ASP.NET Core app from the inside and stops attacks at the database, shell, file and web calls they reach.
For .NET 8 or newer. It uses Lib.Harmony (MIT).

## Start

```sh
kestiro runtime receiver
kestiro runtime apps add shop --language dotnet
```

The second command prints two settings. Set them, and let ASP.NET Core start the library. The code does not change. The
library is not on NuGet; it comes from the source of Kestiro, put beside your app:

```sh
git clone --depth 1 https://github.com/codefreex/kestiro ../kestiro
dotnet add reference ../kestiro/sdks/dotnet/src/Kestiro.Protect
export KESTIRO_APP_URL=... KESTIRO_APP_TOKEN=...
export ASPNETCORE_HOSTINGSTARTUPASSEMBLIES=Kestiro.Protect
dotnet run
```

Or call `app.UseKestiroProtect()` first in `Program.cs`. `KestiroProtect.SetUser(id)` names the signed-in user in the
events of the request.

## How it decides

1. Each request is read once. Text that looks like an attack is recorded.
2. When the app then reaches a dangerous call, the library looks whether a value of the request changed the meaning of
   that call: another SQL statement, another shell command, a path outside the folder, an internal address. Only such a
   call is stopped. Text that merely looks like an attack never stops a call.

It checks: every ADO.NET driver, and Entity Framework and Dapper through them; `Process.Start`; `System.IO`; `HttpClient` and sockets; Scriban, DotLiquid, Fluid, Handlebars and Stubble templates; `BinaryFormatter` and `Newtonsoft.Json` with type names.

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

- Apps that are trimmed or compiled ahead of time: their calls cannot be watched.
- .NET Framework.
- So far tried on Linux only.

## Cost

Added time per request: the median of 400 to 600 requests to the same app with and without the library, in turns, with every
kind of call set to block.
The apps ran in containers on a shared Linux server with 4 processors that also did other work, on 25 December 2026.
Measure your own app before you rely on these numbers.

| App | Plain request | Request with a database query | 3 KB of JSON |
| --- | --- | --- | --- |
| ASP.NET Core | 0.4 ms | 0.9 ms | 0.6 ms |

## Licence

Apache-2.0
