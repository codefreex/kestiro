// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import "strings"

// The session helper libraries (integrations/) mark an agent's work on
// connections that do not go through this proxy. A program that uses one
// may later run behind the proxy, which knows the session better: it signed
// the agent in. The proxy then answers the helper's own statements, word for
// word as they are in integrations/statements.json, without sending them on,
// so nothing the agent says about itself counts. Any other statement that
// touches those settings is refused as before.
const (
	helperPGMark = "SELECT set_config('kestiro.outer', CAST(jsonb_build_array(current_setting('kestiro.session_id', true), " +
		"current_setting('kestiro.actor', true), current_setting('kestiro.outer', true)) AS text), true), " +
		"set_config('kestiro.actor', 'agent', true), set_config('kestiro.session_id', 'SESSION', true)"
	helperPGClear = "SELECT set_config('kestiro.session_id', COALESCE(o->>0, ''), true), set_config('kestiro.actor', COALESCE(o->>1, ''), true), " +
		"set_config('kestiro.outer', COALESCE(o->>2, ''), true) FROM (SELECT CAST(NULLIF(current_setting('kestiro.outer', true), '') AS jsonb) AS o) AS x"
	helperPGNothing = "SELECT '' AS set_config, '' AS set_config, '' AS set_config"

	helperMyFirst = "SUBSTRING_INDEX(COALESCE(@kestiro_outer, ''), ' ', 1)"
	helperMyMark  = "SET @kestiro_outer = CONCAT(COALESCE(@kestiro_session_id, ''), ' ', COALESCE(@kestiro_outer, '')), " +
		"@kestiro_txn = IF(COALESCE(@kestiro_session_id, '') = '', CONV(LEFT(SHA2(UUID(), 256), 13), 16, 10), @kestiro_txn), " +
		"@kestiro_actor = 'agent', @kestiro_session_id = 'SESSION'"
	helperMyClear = "SET @kestiro_session_id = NULLIF(" + helperMyFirst + ", ''), @kestiro_actor = IF(" + helperMyFirst + " = '', NULL, 'agent'), " +
		"@kestiro_txn = IF(" + helperMyFirst + " = '', NULL, @kestiro_txn), " +
		"@kestiro_outer = SUBSTRING(COALESCE(@kestiro_outer, ''), LOCATE(' ', COALESCE(@kestiro_outer, '')) + 1)"
	helperMyNothing = "DO 0"
)

// withoutHelper replaces a helper's statement in a PostgreSQL message with
// one that does nothing.
func withoutHelper(m message) message {
	switch m.typ {
	case 'Q':
		if q, _, ok := cstring(m.payload); ok && helperText(q, helperPGMark, helperPGClear) {
			return queryMsg(helperPGNothing)
		}
	case 'P':
		name, rest, ok := cstring(m.payload)
		if !ok {
			return m
		}
		if q, rest, ok := cstring(rest); ok && helperText(q, helperPGMark, helperPGClear) {
			b := append([]byte(name), 0)
			b = append(append(b, helperPGNothing...), 0)
			return message{typ: 'P', payload: append(b, rest...)}
		}
	}
	return m
}

// withoutMyHelper does the same for a MySQL command.
func withoutMyHelper(p myPacket) myPacket {
	if len(p.data) > 0 && (p.data[0] == comQuery || p.data[0] == comStmtPrepare) && helperText(string(p.data[1:]), helperMyMark, helperMyClear) {
		p.data = append([]byte{p.data[0]}, helperMyNothing...)
		p.raw = myPacketBytes(0, p.data)
	}
	return p
}

// withoutOuterComments removes plain comments before and after a statement:
// libraries add them to say where a query comes from (Rails query log tags,
// sqlcommenter). Comments that a server runs or takes as a hint stay.
func withoutOuterComments(q string) string {
	plain := func(c string) bool {
		return !strings.ContainsAny(c[:min(1, len(c))], "!+") && !strings.HasPrefix(c, "M!") && !strings.Contains(c, "/*")
	}
	for {
		q = strings.TrimSpace(q)
		if rest, ok := strings.CutPrefix(q, "/*"); ok {
			if c, rest, ok := strings.Cut(rest, "*/"); ok && plain(c) {
				q = rest
				continue
			}
		}
		if rest, ok := strings.CutSuffix(q, "*/"); ok {
			if i := strings.LastIndex(rest, "/*"); i >= 0 && plain(rest[i+2:]) && !strings.Contains(rest[i:], "*/") {
				q = rest[:i]
				continue
			}
		}
		return q
	}
}

// helperText reports whether q is exactly one of the helper's statements.
func helperText(q, mark, clear string) bool {
	q = strings.TrimSpace(strings.TrimSuffix(withoutOuterComments(q), ";"))
	q = withoutOuterComments(q)
	// .NET drivers read @name as a parameter, so the helper wraps the
	// statement in a comment that the server runs.
	if strings.HasPrefix(q, "/*!50000 ") && strings.HasSuffix(q, " */") {
		q = q[len("/*!50000 ") : len(q)-len(" */")]
	}
	if q == clear {
		return true
	}
	before, after, _ := strings.Cut(mark, "SESSION")
	if len(q) <= len(before)+len(after) || !strings.HasPrefix(q, before) || !strings.HasSuffix(q, after) {
		return false
	}
	id := q[len(before) : len(q)-len(after)]
	return len(id) <= 128 && strings.IndexFunc(id, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("._:@/+=-", r)
	}) < 0
}
