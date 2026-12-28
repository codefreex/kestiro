# Recovery test suite results

Configuration 1cee1258a4f8 (version v0, seed 1, database postgres, runs 5). Kestiro 0.1.0-dev on linux/amd64.

| System | Exactly right | Damage undone | People's work kept | Values broken | Median time |
| --- | --- | --- | --- | --- | --- |
| Kestiro recovery 0.1.0-dev | 40 of 45 | 2042 of 2080 | 432 of 470 | 0 | 52 ms |
| Restore the last backup | 0 of 45 | 2042 of 2080 | 0 of 470 | 492 | 230 ms |
| SQL written by hand | 21 of 45 | 2042 of 2080 | 372 of 470 | 60 | 18 ms |
| SQL written by hand that checks first | 40 of 45 | 2042 of 2080 | 432 of 470 | 0 | 16 ms |

Kestiro wrote these scenarios, so this is not an independent test. The hand-written SQL gets a complete list of the agent's statements, which few teams have.
