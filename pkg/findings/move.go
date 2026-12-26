// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"fmt"
	"strings"
)

// Move gives the findings whose place starts with filePrefix to another
// project, with everything known about them: their id, status, person, proof
// and history stay. Only the short number is new, because every project counts
// on its own. A finding that the other project has already stays where it is.
// It is used when a connected account is linked to the code that manages it.
func (s *Store) Move(ctx context.Context, from, to, filePrefix, actor string) (int, error) {
	if from == to || filePrefix == "" {
		return 0, nil
	}
	old, err := s.Project(ctx, from)
	if err != nil {
		return 0, err
	}
	if _, err := s.Project(ctx, to); err != nil {
		return 0, err
	}
	if actor == "" {
		actor = SystemActor
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT uid, seq, status, file FROM findings f WHERE project_id=?
		AND NOT EXISTS (SELECT 1 FROM findings g WHERE g.project_id=? AND g.fingerprint=f.fingerprint) ORDER BY seq`, from, to)
	if err != nil {
		return 0, fmt.Errorf("read findings: %w", err)
	}
	type row struct {
		uid, status string
		seq         int64
	}
	var l []row
	for rows.Next() {
		var r row
		var file string
		if err := rows.Scan(&r.uid, &r.seq, &r.status, &file); err != nil {
			rows.Close()
			return 0, fmt.Errorf("read findings: %w", err)
		}
		if strings.HasPrefix(file, filePrefix) {
			l = append(l, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read findings: %w", err)
	}
	now := s.now()
	for _, r := range l {
		var seq int64
		if err := tx.QueryRowContext(ctx, `UPDATE projects SET next_seq = next_seq + 1 WHERE id=? RETURNING next_seq`, to).Scan(&seq); err != nil {
			return 0, fmt.Errorf("allocate finding number: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET project_id=?, seq=?, updated_at=? WHERE uid=?`, to, seq, ts(now), r.uid); err != nil {
			return 0, fmt.Errorf("move finding: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE finding_events SET project_id=? WHERE finding_uid=?`, to, r.uid); err != nil {
			return 0, fmt.Errorf("move finding: %w", err)
		}
		if err := addEvent(ctx, tx, Event{FindingUID: r.uid, At: now, Actor: actor, Kind: EventImported, To: r.status, Reason: "moved here from " + old.Name + ", where it was " + DisplayID(r.seq)}, to); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("move findings: %w", err)
	}
	return len(l), nil
}
