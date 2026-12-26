// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package mcpaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/store"
)

// tsFormat matches the other Guard tables: fixed-width UTC.
const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	// The last tool list seen for each server, so a later audit can check
	// tool descriptions without starting servers again. Pins themselves
	// live in guard_tool_pins (pkg/guard/pins), which the gateway enforces.
	store.Register("mcpaudit", 1, `
CREATE TABLE mcp_tool_lists(
	server   TEXT NOT NULL,
	tool     TEXT NOT NULL,
	def_json TEXT NOT NULL,
	def_hash TEXT NOT NULL,
	seen_at  TEXT NOT NULL,
	PRIMARY KEY(server, tool)
);`)
}

// SaveToolLists stores the latest tool lists (replacing what was stored for
// each listed server).
func SaveToolLists(ctx context.Context, db *store.DB, lists []ToolList, now time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("save tool lists: %w", err)
	}
	defer tx.Rollback()
	at := now.UTC().Format(tsFormat)
	for _, tl := range lists {
		if tl.Error != "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_tool_lists WHERE server=?`, tl.Server); err != nil {
			return fmt.Errorf("save tool lists: %w", err)
		}
		for _, d := range tl.Tools {
			b, err := json.Marshal(d)
			if err != nil {
				return fmt.Errorf("save tool lists: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO mcp_tool_lists(server,tool,def_json,def_hash,seen_at) VALUES(?,?,?,?,?)
				ON CONFLICT(server,tool) DO UPDATE SET def_json=excluded.def_json, def_hash=excluded.def_hash, seen_at=excluded.seen_at`,
				tl.Server, d.Name, string(b), pins.DefinitionHash(d), at); err != nil {
				return fmt.Errorf("save tool lists: %w", err)
			}
		}
	}
	return tx.Commit()
}

// SavedToolLists returns the stored tool lists, by server.
func SavedToolLists(ctx context.Context, db *store.DB) ([]ToolList, error) {
	rows, err := db.QueryContext(ctx, `SELECT server, def_json FROM mcp_tool_lists ORDER BY server, tool`)
	if err != nil {
		return nil, fmt.Errorf("read saved tool lists: %w", err)
	}
	defer rows.Close()
	var out []ToolList
	for rows.Next() {
		var server, js string
		if err := rows.Scan(&server, &js); err != nil {
			return nil, fmt.Errorf("read saved tool lists: %w", err)
		}
		var d pins.ToolDef
		if err := json.Unmarshal([]byte(js), &d); err != nil {
			continue
		}
		d.Server = server
		if len(out) == 0 || out[len(out)-1].Server != server {
			out = append(out, ToolList{Server: server, Source: "saved"})
		}
		out[len(out)-1].Tools = append(out[len(out)-1].Tools, d)
	}
	return out, rows.Err()
}

// Skipped is a tool that was not pinned, with the reason.
type Skipped struct {
	Server string `json:"server"`
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
	// Changed is set when the tool was skipped because it differs from
	// the definition approved earlier.
	Changed bool `json:"changed,omitempty"`
}

// PinResult is the outcome of Pin.
type PinResult struct {
	Pinned  []pins.Pin `json:"pinned"`
	Skipped []Skipped  `json:"skipped,omitempty"`
}

// PinOptions tune Pin.
type PinOptions struct {
	// IncludeFlagged pins tools whose descriptions look poisoned or hide
	// characters. Off by default: pinning approves a tool.
	IncludeFlagged bool
	// InjectionThreshold (0 = default).
	InjectionThreshold float64
	// AcceptChanged re-approves tools whose definition differs from their
	// pin. Off by default, so a routine "pin everything" cannot quietly
	// accept a tool that was changed after approval (a rug pull); the
	// person names the server to accept its changes.
	AcceptChanged bool
	Now           time.Time
}

// Pin approves the given tool definitions: their hashes go into Guard's pin
// table, so the gateway blocks any later change (GRD-010). Tools that look
// poisoned are skipped unless IncludeFlagged is set.
func Pin(ctx context.Context, db *store.DB, lists []ToolList, by string, o PinOptions) (*PinResult, error) {
	if strings.TrimSpace(by) == "" {
		return nil, fmt.Errorf("pinning tools needs the name of the person approving")
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	res := &PinResult{}
	approved := map[string]pins.Pin{}
	if !o.AcceptChanged {
		ps, err := pins.NewStore(db).Pins(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			approved[p.Server+"\x00"+p.Tool] = p
		}
	}
	var defs []pins.ToolDef
	for _, tl := range lists {
		if tl.Error != "" {
			continue
		}
		for _, d := range tl.Tools {
			if strings.TrimSpace(d.Name) == "" || strings.TrimSpace(tl.Server) == "" {
				// One nameless tool must not stop every other tool from
				// being pinned (the pin table needs a server and a name).
				res.Skipped = append(res.Skipped, Skipped{Server: tl.Server, Tool: d.Name, Reason: "the server listed a tool without a name"})
				continue
			}
			if !o.IncludeFlagged {
				if why := flagged(d, o.InjectionThreshold); why != "" {
					res.Skipped = append(res.Skipped, Skipped{Server: tl.Server, Tool: d.Name, Reason: why})
					continue
				}
			}
			if p, ok := approved[tl.Server+"\x00"+d.Name]; ok && p.Hash != pins.DefinitionHash(d) {
				res.Skipped = append(res.Skipped, Skipped{Server: tl.Server, Tool: d.Name, Changed: true,
					Reason: "it changed since " + p.ApprovedBy + " approved it; review it with kestiro mcp verify-pins " + tl.Server +
						", then accept the change with kestiro mcp pin " + tl.Server})
				continue
			}
			d.Server = tl.Server
			defs = append(defs, d)
		}
	}
	if len(defs) > 0 {
		if err := pins.NewStore(db).Approve(ctx, defs, by); err != nil {
			return nil, err
		}
	}
	if err := SaveToolLists(ctx, db, lists, o.Now); err != nil {
		return nil, err
	}
	for _, d := range defs {
		res.Pinned = append(res.Pinned, pins.Pin{Server: d.Server, Tool: d.Name, Hash: pins.DefinitionHash(d), ApprovedBy: by, ApprovedAt: o.Now.UTC()})
	}
	return res, nil
}

func flagged(d pins.ToolDef, threshold float64) string {
	text := strings.Join([]string{d.Name, d.Title, d.Description, schemaText(d.InputSchema), schemaText(d.OutputSchema)}, "\n")
	if h := FindHidden(text, 1); len(h) > 0 {
		return "its description hides characters (" + h[0].Code + ")"
	}
	if pr := pins.Poisoning(d); pr.Over(threshold) {
		return "its description carries instructions for the model"
	}
	return ""
}

// PinStatus is the state of one tool compared with its pin.
type PinStatus string

const (
	PinUnchanged PinStatus = "unchanged"
	PinChanged   PinStatus = "changed"
	PinNew       PinStatus = "not_pinned"
	PinRemoved   PinStatus = "removed"
)

// Label is the customer-facing word.
func (s PinStatus) Label() string {
	switch s {
	case PinUnchanged:
		return "Unchanged"
	case PinChanged:
		return "Changed since approval"
	case PinNew:
		return "Not approved yet"
	case PinRemoved:
		return "No longer offered"
	}
	return string(s)
}

// PinCheck is one tool's comparison.
type PinCheck struct {
	Server     string    `json:"server"`
	Tool       string    `json:"tool"`
	Status     PinStatus `json:"status"`
	PinnedHash string    `json:"pinned_hash,omitempty"`
	NowHash    string    `json:"current_hash,omitempty"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	// Changes names what differs when the old definition is known.
	Changes []string `json:"changes,omitempty"`
}

// VerifyResult is the outcome of VerifyPins.
type VerifyResult struct {
	Checks  []PinCheck `json:"checks"`
	Changed int        `json:"changed"`
	New     int        `json:"not_pinned"`
	Removed int        `json:"removed"`
}

// Drift reports whether any pinned tool changed (a possible rug pull).
func (v *VerifyResult) Drift() bool { return v.Changed > 0 }

// VerifyPins compares current tool lists with the pins. Only servers in
// lists are compared; a pinned tool missing from its server's current list
// is reported as removed.
func VerifyPins(ctx context.Context, db *store.DB, lists []ToolList) (*VerifyResult, error) {
	ps, err := pins.NewStore(db).Pins(ctx)
	if err != nil {
		return nil, err
	}
	saved, err := SavedToolLists(ctx, db)
	if err != nil {
		return nil, err
	}
	old := map[string]pins.ToolDef{}
	for _, tl := range saved {
		for _, d := range tl.Tools {
			old[tl.Server+"\x00"+d.Name] = d
		}
	}
	byKey := map[string]pins.Pin{}
	for _, p := range ps {
		byKey[p.Server+"\x00"+p.Tool] = p
	}
	res := &VerifyResult{}
	for _, tl := range lists {
		if tl.Error != "" {
			continue
		}
		offered := map[string]bool{}
		for _, d := range tl.Tools {
			offered[d.Name] = true
			k := tl.Server + "\x00" + d.Name
			now := pins.DefinitionHash(d)
			c := PinCheck{Server: tl.Server, Tool: d.Name, NowHash: now}
			p, ok := byKey[k]
			switch {
			case !ok:
				c.Status = PinNew
				res.New++
			case p.Hash == now:
				c.Status, c.PinnedHash, c.ApprovedBy = PinUnchanged, p.Hash, p.ApprovedBy
			default:
				c.Status, c.PinnedHash, c.ApprovedBy = PinChanged, p.Hash, p.ApprovedBy
				if o, ok := old[k]; ok && pins.DefinitionHash(o) == p.Hash {
					c.Changes = diffDefs(o, d)
				}
				res.Changed++
			}
			res.Checks = append(res.Checks, c)
		}
		for _, p := range ps {
			if p.Server == tl.Server && !offered[p.Tool] {
				res.Checks = append(res.Checks, PinCheck{Server: p.Server, Tool: p.Tool, Status: PinRemoved, PinnedHash: p.Hash, ApprovedBy: p.ApprovedBy})
				res.Removed++
			}
		}
	}
	sort.SliceStable(res.Checks, func(i, j int) bool {
		if res.Checks[i].Server != res.Checks[j].Server {
			return res.Checks[i].Server < res.Checks[j].Server
		}
		return res.Checks[i].Tool < res.Checks[j].Tool
	})
	return res, nil
}

// diffDefs names the parts of a tool definition that changed.
func diffDefs(a, b pins.ToolDef) []string {
	var out []string
	eq := func(x, y any) bool {
		bx, _ := json.Marshal(x)
		by, _ := json.Marshal(y)
		return string(bx) == string(by)
	}
	if a.Title != b.Title {
		out = append(out, "title")
	}
	if a.Description != b.Description {
		out = append(out, "description")
	}
	if !eq(a.InputSchema, b.InputSchema) {
		out = append(out, "inputs")
	}
	if !eq(a.OutputSchema, b.OutputSchema) {
		out = append(out, "outputs")
	}
	if !eq(a.Annotations, b.Annotations) {
		out = append(out, "annotations")
	}
	return out
}
