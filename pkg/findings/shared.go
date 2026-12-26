// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// A KST number is given out by one computer. The shared reference comes from
// the finding itself (its rule, file and code), so it means the same finding
// on every computer that has the project: a command copied from Kestiro
// Cloud works wherever it is pasted.

// SharedPrefix starts a reference that works on every computer.
const SharedPrefix = "kst_"

const sharedLen = 16

var sharedRef = regexp.MustCompile(`^kst_[0-9a-f]{12,64}$`)

// SharedRef returns the reference of a finding that works on every computer.
func SharedRef(fingerprint string) string {
	f := strings.ToLower(fingerprint)
	if i := strings.LastIndexByte(f, ':'); i >= 0 {
		f = f[i+1:]
	}
	if len(f) < sharedLen || !sharedRef.MatchString(SharedPrefix+f[:sharedLen]) {
		return ""
	}
	return SharedPrefix + f[:sharedLen]
}

// SharedRef returns the reference that works on every computer.
func (f *Finding) SharedRef() string { return SharedRef(f.Fingerprint) }

// shared finds the uid behind a shared reference.
func (s *Store) shared(ctx context.Context, q dbtx, projectID, ref string) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT uid FROM findings WHERE (?='' OR project_id=?) AND instr(lower(fingerprint),?)>0 ORDER BY status IN ('open','fixing') DESC, last_seen DESC LIMIT 2`,
		projectID, projectID, strings.TrimPrefix(ref, SharedPrefix))
	if err != nil {
		return "", fmt.Errorf("look up finding: %w", err)
	}
	defer rows.Close()
	uid := ""
	if rows.Next() {
		if err := rows.Scan(&uid); err != nil {
			return "", fmt.Errorf("look up finding: %w", err)
		}
	}
	if uid == "" {
		return "", notFound("%s is not known on this computer yet. Scan the project first (kestiro scan), then run the command again", ref)
	}
	return uid, rows.Err()
}
