# Layered protection test suite results

Configuration f8a03d9c88b7 (version v0, seed 0, server sensor real). Kestiro 0.1.0-dev on linux/amd64.

| System | Steps caught or put right | Stopped | Noticed | Damage undone | Orders wrong at the end | Ordinary actions stopped or reported | Time to contain |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Kestiro, every layer 0.1.0-dev | 13 of 13 | 8 of 13 | 9 of 13 | 17 of 17 | 0 | 0 of 34 | 1.0 ms |
| Kestiro without: In front of your app | 13 of 13 | 8 of 13 | 9 of 13 | 17 of 17 | 0 | 0 of 34 | 1.0 ms |
| Kestiro without: Inside your app | 13 of 13 | 7 of 13 | 8 of 13 | 21 of 21 | 0 | 0 of 34 | 1.1 ms |
| Kestiro without: On the server | 13 of 13 | 6 of 13 | 7 of 13 | 24 of 24 | 0 | 0 of 34 | 0.9 ms |
| Kestiro without: Around AI agents | 11 of 13 | 6 of 13 | 7 of 13 | 17 of 17 | 0 | 0 of 34 | 35 ms |
| Kestiro without: Package installs | 13 of 13 | 8 of 13 | 9 of 13 | 17 of 17 | 0 | 0 of 34 | 1.8 ms |
| Only the protection in front of the app | 1 of 13 | 1 of 13 | 1 of 13 | 0 of 35 | 35 | 0 of 34 | never |
| No protection | 0 of 13 | 0 of 13 | 0 of 13 | 0 of 39 | 39 | 0 of 34 | never |

Kestiro wrote these attacks, so this is not an independent test.

A step counts as caught when it was stopped, or when it changed nothing and a protection raised an alarm.
