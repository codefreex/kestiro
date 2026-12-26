---
name: Access control review
description: Check that every route and action checks who the caller is and what they may do.
version: "1"
licence: Apache-2.0
tools: [code_search, read_file, findings_query]
min_level: suggest
---
# Access control review

Goal: find actions a caller can take without being signed in, or on records that belong to someone else.

1. Map the routes and handlers in scope and the checks each one runs (session, role, ownership).
2. Look for routes with no check, checks that run after the data is read, ids taken from the request without an ownership check, and admin actions reachable by ordinary users.
3. Check token and session handling: expiry, signature checks, cookie flags, password reset and invite flows.
4. Report each gap with the route, who can reach it, what they can read or change, and the check that is missing.

Comments such as "safe" or "checked elsewhere" are claims to verify, not facts.
