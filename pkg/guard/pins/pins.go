// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package pins protects agents from MCP tool tricks (GRD-010):
//
//   - Pinning: when a person approves a server's tools, each tool
//     definition's hash is stored. A later definition with a different hash
//     (a "rug pull": the server quietly changes what a tool says or does) is
//     blocked until someone approves it again.
//   - Shadowing: two servers offering the same tool name. The agent might
//     call the wrong one, so Guard requires an explicit choice.
//   - Poisoning: tool descriptions that carry instructions for the model.
//
// The gateway loads a Set (an immutable in-memory snapshot) and asks it on
// every call; the Store persists pins and choices in SQLite.
package pins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/store"
)

// tsFormat is a fixed-width UTC timestamp, so stored times sort and compare
// correctly as text.
const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("guard_pins", 1, `
CREATE TABLE guard_tool_pins(
	server      TEXT NOT NULL,
	tool        TEXT NOT NULL,
	def_hash    TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	approved_by TEXT NOT NULL,
	approved_at TEXT NOT NULL,
	PRIMARY KEY(server, tool)
);
CREATE TABLE guard_tool_choices(
	tool       TEXT PRIMARY KEY,
	server     TEXT NOT NULL,
	chosen_by  TEXT NOT NULL,
	chosen_at  TEXT NOT NULL
);`)
}

// ToolDef is an MCP tool definition as a server lists it.
type ToolDef struct {
	Server       string         `json:"server"`
	Name         string         `json:"name"`
	Title        string         `json:"title,omitempty"`
	Description  string         `json:"description,omitempty"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`
}

// DefinitionHash is SHA-256 over the canonical JSON of everything the model
// sees about a tool: name, title, description, schemas and annotations.
// encoding/json sorts map keys, so equal definitions hash equally.
func DefinitionHash(d ToolDef) string {
	b, _ := json.Marshal(struct {
		Name         string         `json:"name"`
		Title        string         `json:"title"`
		Description  string         `json:"description"`
		InputSchema  map[string]any `json:"inputSchema"`
		OutputSchema map[string]any `json:"outputSchema"`
		Annotations  map[string]any `json:"annotations"`
	}{d.Name, d.Title, d.Description, d.InputSchema, d.OutputSchema, d.Annotations})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Status is the outcome of a pin check.
type Status string

const (
	// Pinned: the definition matches the approved one.
	Pinned Status = "pinned"
	// Changed: the definition differs from the approved one (rug pull).
	Changed Status = "changed"
	// Unpinned: nobody has approved this tool yet.
	Unpinned Status = "unpinned"
)

// Pin is one approved tool definition.
type Pin struct {
	Server     string    `json:"server"`
	Tool       string    `json:"tool"`
	Hash       string    `json:"hash"`
	ApprovedBy string    `json:"approved_by"`
	ApprovedAt time.Time `json:"approved_at"`
}

// Set is an immutable snapshot used on the hot path.
type Set struct {
	pins    map[string]string   // server\x00tool -> hash
	servers map[string][]string // tool -> servers offering it
	choices map[string]string   // tool -> chosen server
}

func key(server, tool string) string { return server + "\x00" + tool }

// NewSet builds a snapshot. offered lists the tools each server currently
// offers (from the gateway's tools/list calls); it drives shadowing checks.
func NewSet(pins []Pin, choices map[string]string, offered []ToolDef) *Set {
	s := &Set{pins: map[string]string{}, servers: map[string][]string{}, choices: map[string]string{}}
	for _, p := range pins {
		s.pins[key(p.Server, p.Tool)] = p.Hash
	}
	for t, srv := range choices {
		s.choices[t] = srv
	}
	seen := map[string]bool{}
	for _, d := range offered {
		k := key(d.Server, d.Name)
		if seen[k] {
			continue
		}
		seen[k] = true
		s.servers[d.Name] = append(s.servers[d.Name], d.Server)
	}
	for t := range s.servers {
		sort.Strings(s.servers[t])
	}
	return s
}

// Check compares a tool's current definition hash with its pin.
func (s *Set) Check(server, tool, hash string) Status {
	if s == nil {
		return Unpinned
	}
	want, ok := s.pins[key(server, tool)]
	switch {
	case !ok:
		return Unpinned
	case want == hash:
		return Pinned
	}
	return Changed
}

// Shadowed reports whether more than one server offers tool and, if so,
// whether server is the explicitly chosen one.
func (s *Set) Shadowed(tool, server string) (servers []string, chosen bool) {
	if s == nil {
		return nil, true
	}
	srv := s.servers[tool]
	if len(srv) < 2 {
		return nil, true
	}
	c, ok := s.choices[tool]
	return append([]string(nil), srv...), ok && c == server
}

// Collisions lists every tool name offered by more than one server.
func (s *Set) Collisions() map[string][]string {
	out := map[string][]string{}
	for t, srv := range s.servers {
		if len(srv) > 1 {
			out[t] = append([]string(nil), srv...)
		}
	}
	return out
}

// Poisoning scans a tool's description and the descriptions inside its
// schemas for instructions aimed at the model.
func Poisoning(d ToolDef) detect.InjectionResult {
	var parts []string
	parts = append(parts, d.Title, d.Description)
	collectDescriptions(d.InputSchema, &parts, 0)
	collectDescriptions(d.OutputSchema, &parts, 0)
	return detect.Injection(strings.Join(parts, "\n"))
}

func collectDescriptions(v any, out *[]string, depth int) {
	if depth > 16 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if s, ok := e.(string); ok && (k == "description" || k == "title" || k == "default") {
				*out = append(*out, s)
				continue
			}
			collectDescriptions(e, out, depth+1)
		}
	case []any:
		for _, e := range t {
			collectDescriptions(e, out, depth+1)
		}
	}
}

// Store persists pins and choices.
type Store struct {
	db  *store.DB
	now func() time.Time
}

// NewStore returns a pin store on db.
func NewStore(db *store.DB) *Store { return &Store{db: db, now: time.Now} }

// Approve pins the given definitions (approving a server's tools).
func (s *Store) Approve(ctx context.Context, defs []ToolDef, by string) error {
	if strings.TrimSpace(by) == "" {
		return fmt.Errorf("approving tools needs the name of the person approving")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("pin tools: %w", err)
	}
	defer tx.Rollback()
	at := s.now().UTC().Format(tsFormat)
	for _, d := range defs {
		if d.Server == "" || d.Name == "" {
			return fmt.Errorf("tool definition needs a server and a name")
		}
		desc := d.Description
		if len(desc) > 500 {
			desc = desc[:500]
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO guard_tool_pins(server,tool,def_hash,description,approved_by,approved_at)
			VALUES(?,?,?,?,?,?) ON CONFLICT(server,tool) DO UPDATE SET def_hash=excluded.def_hash,
			description=excluded.description, approved_by=excluded.approved_by, approved_at=excluded.approved_at`,
			d.Server, d.Name, DefinitionHash(d), desc, by, at); err != nil {
			return fmt.Errorf("pin tools: %w", err)
		}
	}
	return tx.Commit()
}

// Choose records which server a shadowed tool name should go to.
func (s *Store) Choose(ctx context.Context, tool, server, by string) error {
	if tool == "" || server == "" || strings.TrimSpace(by) == "" {
		return fmt.Errorf("choosing a server needs the tool, the server and who chose")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO guard_tool_choices(tool,server,chosen_by,chosen_at) VALUES(?,?,?,?)
		ON CONFLICT(tool) DO UPDATE SET server=excluded.server, chosen_by=excluded.chosen_by, chosen_at=excluded.chosen_at`,
		tool, server, by, s.now().UTC().Format(tsFormat))
	if err != nil {
		return fmt.Errorf("choose server: %w", err)
	}
	return nil
}

// Pins lists every pin.
func (s *Store) Pins(ctx context.Context) ([]Pin, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT server,tool,def_hash,approved_by,approved_at FROM guard_tool_pins ORDER BY server,tool`)
	if err != nil {
		return nil, fmt.Errorf("read pins: %w", err)
	}
	defer rows.Close()
	var out []Pin
	for rows.Next() {
		var p Pin
		var at string
		if err := rows.Scan(&p.Server, &p.Tool, &p.Hash, &p.ApprovedBy, &at); err != nil {
			return nil, fmt.Errorf("read pins: %w", err)
		}
		p.ApprovedAt, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, p)
	}
	return out, rows.Err()
}

// Choices returns tool -> chosen server.
func (s *Store) Choices(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tool,server FROM guard_tool_choices`)
	if err != nil {
		return nil, fmt.Errorf("read tool choices: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var t, srv string
		if err := rows.Scan(&t, &srv); err != nil {
			return nil, err
		}
		out[t] = srv
	}
	return out, rows.Err()
}

// Snapshot loads pins and choices into a Set for the offered tools.
func (s *Store) Snapshot(ctx context.Context, offered []ToolDef) (*Set, error) {
	ps, err := s.Pins(ctx)
	if err != nil {
		return nil, err
	}
	cs, err := s.Choices(ctx)
	if err != nil {
		return nil, err
	}
	return NewSet(ps, cs, offered), nil
}
