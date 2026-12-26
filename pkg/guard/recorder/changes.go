// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"context"
	"encoding/json"
	"fmt"
)

// More record kinds. A coding agent's hook runs before and after an action
// as two short programs, so the result is a record of its own, linked to
// the call by Link.
const (
	KindResult = "result" // what an earlier call returned and changed
	KindModel  = "model"  // a model's answer, kept so a session can be replayed
)

// What a step did to something.
const (
	Created = "created"
	Changed = "changed"
	Deleted = "deleted"
)

// Change is one thing a step changed: a file, a database row, a table.
type Change struct {
	// Kind is file, row, table or record.
	Kind string `json:"kind"`
	// Name is the path of a file or the name of a table.
	Name string `json:"name"`
	// Key names the row or record inside Name.
	Key string `json:"key,omitempty"`
	// Action is created, changed or deleted.
	Action string `json:"action"`
	// Before and After are the contents, masked. They are left out, with a
	// Note saying why, when they are too large or not text.
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// Line is the number of the first line in Before and After (0 or 1:
	// they start at the top).
	Line int    `json:"line,omitempty"`
	Note string `json:"note,omitempty"`
}

// Link ties a result to the call it belongs to; it is the start of the
// record's data.
type Link struct {
	CallSeq int64    `json:"call_seq"`
	Changes []Change `json:"changes,omitempty"`
}

// LinkOf reads the link of a result record (a zero CallSeq when there is
// none).
func LinkOf(rec Record) Link {
	var l Link
	if rec.Kind == KindResult || rec.Kind == KindCall {
		_ = json.Unmarshal(rec.Data, &l)
	}
	return l
}

// RecordsFrom returns up to limit records of a session after seq, in order.
func (r *Recorder) RecordsFrom(ctx context.Context, sessionID string, after int64, limit int) ([]Record, error) {
	return queryRecords(ctx, r.db, ` WHERE session_id=? AND seq>? ORDER BY seq LIMIT ?`, sessionID, after, limit)
}

func queryRecords(ctx context.Context, q reader, where string, args ...any) ([]Record, error) {
	rows, err := q.QueryContext(ctx, recordSelect+where, args...)
	if err != nil {
		return nil, fmt.Errorf("read records: %w", err)
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("read records: %w", err)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
