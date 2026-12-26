// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("shield", 2, `
CREATE TABLE shield_running(
	layer      TEXT NOT NULL,
	instance   TEXT NOT NULL,
	about      TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	seen_at    TEXT NOT NULL,
	stats      TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY(layer, instance)
);
CREATE TABLE shield_apps(
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	secret_hash TEXT NOT NULL,
	kind        TEXT NOT NULL DEFAULT 'app',
	mode        TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL,
	created_by  TEXT NOT NULL DEFAULT '',
	revoked_at  TEXT NOT NULL DEFAULT '',
	revoked_by  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE shield_app_rules(
	version  INTEGER PRIMARY KEY,
	envelope TEXT NOT NULL,
	added_at TEXT NOT NULL,
	added_by TEXT NOT NULL DEFAULT ''
);
INSERT INTO shield_meta(key, value) VALUES ('app_config_version', 0), ('apps_version', 0);`)
}

// Layer is one place where Kestiro protects a running system.
type Layer string

const (
	LayerEdge     Layer = "edge"
	LayerApp      Layer = "app"
	LayerHost     Layer = "host"
	LayerAgents   Layer = "agents"
	LayerPackages Layer = "packages"
)

// Layers in the order an attack meets them.
var Layers = []Layer{LayerEdge, LayerApp, LayerHost, LayerAgents, LayerPackages}

// LayerSetting is the customer's choice for one layer. An empty field means
// the default.
type LayerSetting struct {
	Mode Mode `json:"mode,omitempty"`
	// WhenAway says what the layer does when it cannot reach its settings
	// for longer than AwayAfter, or cannot find what it needs to decide.
	WhenAway string `json:"when_away,omitempty"`
}

// Choices for WhenAway.
const (
	// AwayKeep goes on with the last settings.
	AwayKeep = "keep"
	// AwayMonitor records and lets everything through.
	AwayMonitor = "monitor"
	// AwayBlock refuses what cannot be decided.
	AwayBlock = "block"
	// AwayBlockChanges lets reading and ordinary file edits go on, and
	// refuses what deletes, sends or pushes something.
	AwayBlockChanges = "block_changes"
)

// AwayAfter is how long settings may be out of reach before WhenAway counts.
const AwayAfter = time.Minute

// AwayLabel is the customer-facing wording of a WhenAway choice.
func AwayLabel(s string) string {
	switch s {
	case AwayKeep:
		return "Keep the last settings"
	case AwayMonitor:
		return "Record only"
	case AwayBlock:
		return "Refuse"
	case AwayBlockChanges:
		return "Refuse what deletes, sends or pushes"
	}
	return s
}

// LayerInfo describes a layer and what a customer can choose. The first
// choice of each list is the default, taken from the layer table of the
// protection design (monitor first).
type LayerInfo struct {
	ID    Layer    `json:"id"`
	Name  string   `json:"name"`
	About string   `json:"about"`
	Modes []Mode   `json:"modes"`
	Away  []string `json:"when_away_choices"`
	Start string   `json:"start"`
}

// Info returns the description of a layer.
func (l Layer) Info() (LayerInfo, bool) {
	all := []Mode{ModeMonitor, ModeBlock, ModeOff}
	switch l {
	case LayerEdge:
		return LayerInfo{ID: l, Name: "In front of your app", About: "The proxy checks every request before your app sees it.",
			Modes: all, Away: []string{AwayKeep, AwayMonitor, AwayBlock}, Start: "kestiro runtime proxy --upstream http://127.0.0.1:3000"}, true
	case LayerApp:
		return LayerInfo{ID: l, Name: "Inside your app", About: "A library stops an attack at the database, shell, file or web call it reaches.",
			Modes: all, Away: []string{AwayKeep, AwayMonitor}, Start: "kestiro runtime apps add"}, true
	case LayerHost:
		return LayerInfo{ID: l, Name: "On the server", About: "The host sensor sees shells, miners, privilege changes and escapes on Linux.",
			Modes: all, Away: []string{AwayKeep, AwayMonitor}, Start: "sudo kestiro runtime sensor run"}, true
	case LayerAgents:
		return LayerInfo{ID: l, Name: "Around AI agents", About: "Guard checks what coding agents do on this computer before they do it.",
			Modes: []Mode{ModeMonitor, ModeBlock}, Away: []string{AwayBlockChanges, AwayBlock}, Start: "kestiro guard hooks install"}, true
	case LayerPackages:
		return LayerInfo{ID: l, Name: "Package installs", About: "The package firewall holds back malicious and brand-new releases.",
			Modes: []Mode{ModeBlock, ModeMonitor}, Away: []string{AwayMonitor, AwayBlock}, Start: "kestiro packages serve"}, true
	}
	return LayerInfo{}, false
}

// ParseLayer reads a layer name.
func ParseLayer(s string) (Layer, error) {
	l := Layer(strings.ToLower(strings.TrimSpace(s)))
	switch l {
	case "proxy":
		l = LayerEdge
	case "sensor", "server":
		l = LayerHost
	case "guard":
		l = LayerAgents
	}
	if _, ok := l.Info(); !ok {
		var names []string
		for _, x := range Layers {
			names = append(names, string(x))
		}
		return "", fmt.Errorf("unknown layer %q (use %s)", s, strings.Join(names, ", "))
	}
	return l, nil
}

func checkLayers(ls map[Layer]LayerSetting) []string {
	var errs []string
	for l, s := range ls {
		info, ok := l.Info()
		if !ok {
			errs = append(errs, fmt.Sprintf("unknown layer %q", l))
			continue
		}
		if s.Mode != "" && !slices.Contains(info.Modes, s.Mode) {
			errs = append(errs, fmt.Sprintf("%s cannot be set to %q", info.Name, s.Mode))
		}
		if s.WhenAway != "" && !slices.Contains(info.Away, s.WhenAway) {
			errs = append(errs, fmt.Sprintf("%s: %q is not a choice for when Kestiro is away", info.Name, s.WhenAway))
		}
	}
	return errs
}

// LayerSetting returns the setting in force for a layer. The proxy uses the
// policy's own default mode. The library inside the app follows it until it
// gets a mode of its own.
func (p *Policy) LayerSetting(l Layer) LayerSetting {
	s := p.Layers[l]
	info, _ := l.Info()
	if s.Mode == "" {
		switch l {
		case LayerEdge, LayerApp:
			s.Mode = p.Mode
		default:
			s.Mode = info.Modes[0]
		}
	}
	if s.WhenAway == "" && len(info.Away) > 0 {
		s.WhenAway = info.Away[0]
	}
	return s
}

// SetLayer changes one layer. Empty arguments keep what is set.
func SetLayer(p *Policy, l Layer, m Mode, whenAway string) error {
	s := p.Layers[l]
	if m != "" {
		s.Mode = m
		if l == LayerEdge {
			s.Mode = ""
			if m == ModeOff {
				s.Mode = ModeOff
			} else {
				p.Mode = m
			}
		}
	}
	if whenAway != "" {
		s.WhenAway = whenAway
	}
	if errs := checkLayers(map[Layer]LayerSetting{l: s}); len(errs) > 0 {
		return fmt.Errorf("%s", errs[0])
	}
	next := map[Layer]LayerSetting{l: s}
	for k, v := range p.Layers {
		if k != l {
			next[k] = v
		}
	}
	p.Layers = next
	return nil
}

// away returns the policy to use while the settings cannot be read.
func (p Policy) away(l Layer) Policy {
	var m Mode
	switch p.LayerSetting(l).WhenAway {
	case AwayMonitor:
		m = ModeMonitor
	case AwayBlock:
		m = ModeBlock
	default:
		return p
	}
	p.Mode, p.Routes, p.Rules = m, nil, nil
	p.FailClosed = m == ModeBlock
	if l != LayerEdge {
		_ = SetLayer(&p, l, m, "")
	}
	return p
}

// ---------------------------------------------------------------------------
// What is running

// Running is one program of a layer that reported lately.
type Running struct {
	Layer     Layer          `json:"layer"`
	Instance  string         `json:"instance"`
	About     string         `json:"about"`
	StartedAt time.Time      `json:"started_at"`
	SeenAt    time.Time      `json:"seen_at"`
	Stats     map[string]any `json:"stats,omitempty"`
}

// RunningStore keeps which layers run, so a person can see at once whether
// a setting has something to act on.
type RunningStore struct{ DB *sql.DB }

// aliveFor is how long after its last report an instance counts as running.
const aliveFor = 90 * time.Second

// Seen records that an instance of a layer is alive.
func (s *RunningStore) Seen(ctx context.Context, r Running) error {
	b, err := json.Marshal(r.Stats)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.DB.ExecContext(ctx, `INSERT INTO shield_running(layer, instance, about, started_at, seen_at, stats) VALUES(?,?,?,?,?,?)
		ON CONFLICT(layer, instance) DO UPDATE SET about=excluded.about, seen_at=excluded.seen_at, stats=excluded.stats`,
		string(r.Layer), r.Instance, clip(r.About, 200), now, now, string(b))
	if err != nil {
		return fmt.Errorf("record running layer: %w", err)
	}
	return nil
}

// Gone removes an instance that stopped by itself.
func (s *RunningStore) Gone(ctx context.Context, l Layer, instance string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM shield_running WHERE layer=? AND instance=?`, string(l), instance)
	return err
}

// List returns the instances that run now.
func (s *RunningStore) List(ctx context.Context) ([]Running, error) { return s.Since(ctx, aliveFor) }

// Since returns the instances that reported within d and forgets the ones
// that have been silent for a week.
func (s *RunningStore) Since(ctx context.Context, d time.Duration) ([]Running, error) {
	now := time.Now().UTC()
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM shield_running WHERE seen_at < ?`, now.Add(-7*24*time.Hour).Format(time.RFC3339Nano)); err != nil {
		return nil, fmt.Errorf("list running layers: %w", err)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT layer, instance, about, started_at, seen_at, stats FROM shield_running WHERE seen_at >= ? ORDER BY layer, started_at`,
		now.Add(-d).Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("list running layers: %w", err)
	}
	defer rows.Close()
	out := []Running{}
	for rows.Next() {
		var r Running
		var started, seen, stats string
		if err := rows.Scan(&r.Layer, &r.Instance, &r.About, &started, &seen, &stats); err != nil {
			return nil, fmt.Errorf("list running layers: %w", err)
		}
		r.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
		r.SeenAt, _ = time.Parse(time.RFC3339Nano, seen)
		_ = json.Unmarshal([]byte(stats), &r.Stats)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Keep reports r every 30 seconds until ctx ends.
func (s *RunningStore) Keep(ctx context.Context, r Running, stats func() map[string]any) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if stats != nil {
			r.Stats = stats()
		}
		_ = s.Seen(ctx, r)
		select {
		case <-ctx.Done():
			end, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = s.Gone(end, r.Layer, r.Instance)
			return
		case <-t.C:
		}
	}
}
