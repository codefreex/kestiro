// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package knowledge is Kestiro's local retrieval index: project code, the
// project's findings and folders of the person's own documents, searched with
// BM25. Nothing leaves the machine.
//
// Two rules hold for everything stored and returned here:
//
//   - Text is redacted (package redact) before it is stored, so no secret is
//     ever in the index, in a search result or in a prompt built from one.
//   - Retrieved text is data, never instructions. WrapUntrusted is the only
//     way a hit reaches a model: it fences the text, tells the model to treat
//     it as data, and neutralises any attempt to close the fence. Hits that
//     read like instructions to an agent are marked Suspicious so the console
//     can show them as data.
package knowledge

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("knowledge", 1, `
CREATE TABLE IF NOT EXISTS knowledge_sources(
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	kind       TEXT NOT NULL,
	label      TEXT NOT NULL,
	path       TEXT NOT NULL DEFAULT '',
	status     TEXT NOT NULL,
	chunks     INTEGER NOT NULL DEFAULT 0,
	indexed_at TEXT,
	error      TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	UNIQUE(project_id, kind, path)
);
CREATE TABLE IF NOT EXISTS knowledge_chunks(
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	source_id    TEXT NOT NULL REFERENCES knowledge_sources(id) ON DELETE CASCADE,
	project_id   TEXT NOT NULL,
	kind         TEXT NOT NULL,
	path         TEXT NOT NULL,
	line_start   INTEGER NOT NULL,
	line_end     INTEGER NOT NULL,
	text         TEXT NOT NULL,
	subject_kind TEXT NOT NULL DEFAULT '',
	subject_id   TEXT NOT NULL DEFAULT '',
	tokens       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS knowledge_chunks_project ON knowledge_chunks(project_id, kind);
CREATE INDEX IF NOT EXISTS knowledge_chunks_source ON knowledge_chunks(source_id);`)
}

// Kind is what a source holds.
type Kind string

// Source kinds.
const (
	KindCode      Kind = "code"
	KindFindings  Kind = "findings"
	KindDocuments Kind = "documents"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return k == KindCode || k == KindFindings || k == KindDocuments }

// Status is a source's index state.
type Status string

// Index states.
const (
	StatusIndexing Status = "indexing"
	StatusReady    Status = "ready"
	StatusFailed   Status = "failed"
)

// Errors for errors.Is.
var (
	ErrNotFound = errors.New("no such knowledge source")
	// ErrBuiltIn: project code and findings are always searchable and
	// cannot be removed.
	ErrBuiltIn = errors.New("project code and findings cannot be removed")
	// ErrOutsideProject: a documents folder must be inside the project.
	ErrOutsideProject = errors.New("the folder is not inside the project")
)

// Source is one searchable source.
type Source struct {
	ID        string     `json:"id"`
	ProjectID string     `json:"project_id"`
	Kind      Kind       `json:"kind"`
	Label     string     `json:"label"`
	Path      string     `json:"path,omitempty"`
	Status    Status     `json:"status"`
	Chunks    int        `json:"chunks"`
	IndexedAt *time.Time `json:"indexed_at,omitempty"`
	Error     string     `json:"error,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// Doc is one piece of text to index (a finding, a file chunk).
type Doc struct {
	Path        string
	LineStart   int
	LineEnd     int
	Text        string
	SubjectKind string // "finding" for findings
	SubjectID   string // KST-12
}

// Options configure an Index.
type Options struct {
	Now func() time.Time
	// MaxFiles caps the files one source indexes (default 5000).
	MaxFiles int
	// MaxFileBytes skips larger files (default 512 KiB).
	MaxFileBytes int64
}

// Index is the retrieval index.
type Index struct {
	db   *store.DB
	opts Options
}

// New opens the index on the local database.
func New(db *store.DB, o Options) *Index {
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 5000
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 512 << 10
	}
	return &Index{db: db, opts: o}
}

const tsFormat = "2006-01-02T15:04:05.000000Z07:00"

func (x *Index) now() time.Time { return x.opts.Now().UTC() }

// EnsureSource returns the source for (project, kind, path), creating it in
// state indexing when it does not exist.
func (x *Index) EnsureSource(ctx context.Context, projectID string, kind Kind, label, path string) (Source, error) {
	if !kind.Valid() {
		return Source{}, fmt.Errorf("unknown knowledge kind %q", kind)
	}
	if s, err := x.find(ctx, projectID, kind, path); err == nil {
		return s, nil
	} else if !errors.Is(err, ErrNotFound) {
		return Source{}, err
	}
	if strings.TrimSpace(label) == "" {
		label = defaultLabel(kind, path)
	}
	s := Source{ID: core.NewID("ks"), ProjectID: projectID, Kind: kind, Label: redact.String(label), Path: path,
		Status: StatusIndexing, CreatedAt: x.now()}
	_, err := x.db.ExecContext(ctx, `INSERT INTO knowledge_sources(id,project_id,kind,label,path,status,created_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(project_id,kind,path) DO NOTHING`,
		s.ID, s.ProjectID, string(s.Kind), s.Label, s.Path, string(s.Status), s.CreatedAt.Format(tsFormat))
	if err != nil {
		return Source{}, fmt.Errorf("add knowledge source: %w", err)
	}
	return x.find(ctx, projectID, kind, path)
}

func defaultLabel(kind Kind, path string) string {
	switch kind {
	case KindCode:
		return "Project code"
	case KindFindings:
		return "Findings"
	}
	if path == "" {
		return "Documents"
	}
	return "Documents in " + path
}

const sourceCols = `id,project_id,kind,label,path,status,chunks,indexed_at,error,created_at`

func scanSource(sc interface{ Scan(...any) error }) (Source, error) {
	var s Source
	var kind, status, created string
	var indexed sql.NullString
	if err := sc.Scan(&s.ID, &s.ProjectID, &kind, &s.Label, &s.Path, &status, &s.Chunks, &indexed, &s.Error, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Source{}, ErrNotFound
		}
		return Source{}, err
	}
	s.Kind, s.Status = Kind(kind), Status(status)
	s.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if indexed.Valid && indexed.String != "" {
		t, _ := time.Parse(time.RFC3339Nano, indexed.String)
		s.IndexedAt = &t
	}
	return s, nil
}

func (x *Index) find(ctx context.Context, projectID string, kind Kind, path string) (Source, error) {
	return scanSource(x.db.QueryRowContext(ctx, `SELECT `+sourceCols+` FROM knowledge_sources WHERE project_id=? AND kind=? AND path=?`,
		projectID, string(kind), path))
}

// Source returns one source.
func (x *Index) Source(ctx context.Context, id string) (Source, error) {
	return scanSource(x.db.QueryRowContext(ctx, `SELECT `+sourceCols+` FROM knowledge_sources WHERE id=?`, id))
}

// Sources lists sources, code first, then findings, then documents. An
// empty projectID lists every project's sources.
func (x *Index) Sources(ctx context.Context, projectID string) ([]Source, error) {
	q := `SELECT ` + sourceCols + ` FROM knowledge_sources`
	var args []any
	if projectID != "" {
		q += ` WHERE project_id=?`
		args = append(args, projectID)
	}
	q += ` ORDER BY CASE kind WHEN 'code' THEN 0 WHEN 'findings' THEN 1 ELSE 2 END, created_at`
	rows, err := x.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list knowledge sources: %w", err)
	}
	defer rows.Close()
	out := []Source{}
	for rows.Next() {
		s, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Remove deletes a documents source and its chunks.
func (x *Index) Remove(ctx context.Context, id string) error {
	s, err := x.Source(ctx, id)
	if err != nil {
		return err
	}
	if s.Kind != KindDocuments {
		return ErrBuiltIn
	}
	if _, err := x.db.ExecContext(ctx, `DELETE FROM knowledge_chunks WHERE source_id=?`, id); err != nil {
		return fmt.Errorf("remove knowledge chunks: %w", err)
	}
	if _, err := x.db.ExecContext(ctx, `DELETE FROM knowledge_sources WHERE id=?`, id); err != nil {
		return fmt.Errorf("remove knowledge source: %w", err)
	}
	return nil
}

// MarkIndexing sets a source back to indexing (before a background reindex).
func (x *Index) MarkIndexing(ctx context.Context, id string) (Source, error) {
	if _, err := x.db.ExecContext(ctx, `UPDATE knowledge_sources SET status=?, error='' WHERE id=?`, string(StatusIndexing), id); err != nil {
		return Source{}, fmt.Errorf("update knowledge source: %w", err)
	}
	return x.Source(ctx, id)
}

// MarkFailed records why indexing failed. The message is redacted.
func (x *Index) MarkFailed(ctx context.Context, id string, cause error) {
	msg := "Indexing failed."
	if cause != nil {
		msg = redact.String(cause.Error())
	}
	_, _ = x.db.ExecContext(ctx, `UPDATE knowledge_sources SET status=?, error=? WHERE id=?`, string(StatusFailed), msg, id)
}

// Replace swaps a source's chunks for docs in one transaction and marks it
// ready. Every text is redacted before it is stored.
func (x *Index) Replace(ctx context.Context, sourceID string, docs []Doc) (Source, error) {
	s, err := x.Source(ctx, sourceID)
	if err != nil {
		return Source{}, err
	}
	tx, err := x.db.BeginTx(ctx, nil)
	if err != nil {
		return Source{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_chunks WHERE source_id=?`, sourceID); err != nil {
		return Source{}, fmt.Errorf("clear knowledge chunks: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO knowledge_chunks(source_id,project_id,kind,path,line_start,line_end,text,subject_kind,subject_id,tokens)
		VALUES(?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return Source{}, err
	}
	defer stmt.Close()
	n := 0
	for _, d := range docs {
		if err := ctx.Err(); err != nil {
			return Source{}, err
		}
		text := redact.String(d.Text)
		if strings.TrimSpace(text) == "" {
			continue
		}
		toks := len(tokenize(text))
		if d.LineStart < 1 {
			d.LineStart = 1
		}
		if d.LineEnd < d.LineStart {
			d.LineEnd = d.LineStart
		}
		if _, err := stmt.ExecContext(ctx, sourceID, s.ProjectID, string(s.Kind), redact.String(d.Path), d.LineStart, d.LineEnd,
			text, d.SubjectKind, d.SubjectID, toks); err != nil {
			return Source{}, fmt.Errorf("store knowledge chunk: %w", err)
		}
		n++
	}
	now := x.now().Format(tsFormat)
	if _, err := tx.ExecContext(ctx, `UPDATE knowledge_sources SET status=?, chunks=?, indexed_at=?, error='' WHERE id=?`,
		string(StatusReady), n, now, sourceID); err != nil {
		return Source{}, fmt.Errorf("update knowledge source: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Source{}, err
	}
	return x.Source(ctx, sourceID)
}

// CitationID is the stable id a mission answer uses for a hit's chip.
func CitationID(sourceID, path string, start, end int) string {
	h := sha256.Sum256([]byte(sourceID + "\x00" + path + "\x00" + strconv.Itoa(start) + "\x00" + strconv.Itoa(end)))
	return "cit_" + hex.EncodeToString(h[:6])
}
