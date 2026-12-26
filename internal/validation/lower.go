// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validation

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/validate"
)

// lower sets one layer to record only because the events with these ids were
// wrong alarms. A page, a rule, a temporary rule and an app can have a mode
// of their own that wins over the layer. Those that caused a wrong alarm go
// to record only too, otherwise people would still be stopped. The others go
// on blocking and are named, and no other layer changes. With try nothing is
// changed.
func lower(ctx context.Context, ps protection.Store, id shield.Layer, uids []string, try bool) (validate.Lowered, error) {
	var out validate.Lowered
	if id != shield.LayerEdge && id != shield.LayerApp {
		ls, err := ps.Layers(ctx)
		if err != nil {
			return out, err
		}
		i := slices.IndexFunc(ls, func(l protection.Layer) bool { return l.ID == id })
		if out.Changed = i >= 0 && ls[i].Mode == shield.ModeBlock; !out.Changed || try {
			return out, nil
		}
		return out, ps.SetLayer(ctx, id, shield.ModeMonitor, "")
	}
	evs, err := eventsOf(ctx, ps, uids)
	if err != nil {
		return out, err
	}
	store := &shield.PolicyStore{DB: ps.DB}
	p, err := store.Load(ctx)
	if err != nil {
		return out, err
	}
	blocked := p.LayerSetting(id).Mode == shield.ModeBlock
	if out.Eased, err = ease(&p, id, evs); err != nil {
		return out, err
	}
	rules := &shield.RuleStore{DB: ps.DB}
	active, err := rules.Active(ctx)
	if err != nil {
		return out, err
	}
	var easeRules, easeApps []string
	for _, r := range active {
		if r.Mode != shield.ModeBlock {
			continue
		}
		name := fmt.Sprintf("the temporary rule %q", r.Title)
		if slices.ContainsFunc(evs, func(e shield.Event) bool { return e.TempRuleID == r.ID }) {
			easeRules, out.Eased = append(easeRules, r.ID), append(out.Eased, name)
		} else {
			out.Still = append(out.Still, name)
		}
	}
	apps := &shield.AppStore{DB: ps.DB}
	if id == shield.LayerApp {
		list, err := apps.List(ctx, false)
		if err != nil {
			return out, err
		}
		for _, a := range list {
			if a.Mode != shield.ModeBlock {
				continue
			}
			if slices.ContainsFunc(evs, func(e shield.Event) bool { return e.Detail["app"] == a.Name }) {
				easeApps, out.Eased = append(easeApps, a.ID), append(out.Eased, "the app "+a.Name)
			} else {
				out.Still = append(out.Still, "the app "+a.Name)
			}
		}
	}
	out.Still = append(out.Still, blocking(&p, id)...)
	if out.Changed = blocked || len(out.Eased) > 0; !out.Changed || try {
		return out, nil
	}
	if _, err := store.Update(ctx, ps.Actor, func(p *shield.Policy) error {
		_, err := ease(p, id, evs)
		return err
	}); err != nil {
		return out, err
	}
	var errs []error
	for _, r := range easeRules {
		_, err := rules.SetMode(ctx, r, shield.ModeMonitor)
		errs = append(errs, err)
	}
	for _, a := range easeApps {
		_, err := apps.SetMode(ctx, a, shield.ModeMonitor)
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}

// eventsOf reads events of the runtime protection by their ids.
func eventsOf(ctx context.Context, ps protection.Store, uids []string) ([]shield.Event, error) {
	var out []shield.Event
	for _, uid := range uids {
		var id int64
		rows, err := ps.DB.QueryContext(ctx, `SELECT id FROM shield_events WHERE uid = ?`, uid)
		if err != nil {
			return nil, fmt.Errorf("read the wrong alarms: %w", err)
		}
		for rows.Next() {
			err = errors.Join(err, rows.Scan(&id))
		}
		if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("read the wrong alarms: %w", err)
		}
		if id == 0 {
			continue
		}
		l, err := (&shield.EventStore{DB: ps.DB}).List(ctx, shield.EventFilter{AfterID: id - 1, Oldest: true, Limit: 1})
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// ease changes the settings: the layer, and every page and rule of its own
// that stopped one of the events.
func ease(p *shield.Policy, id shield.Layer, evs []shield.Event) ([]string, error) {
	if id == shield.LayerEdge && p.Layers[shield.LayerApp].Mode == "" {
		// The library inside the app follows the layer in front of it until
		// it has a mode of its own. It had no wrong alarms, so it keeps
		// what it does now.
		if err := shield.SetLayer(p, shield.LayerApp, p.Mode, ""); err != nil {
			return nil, err
		}
	}
	if p.LayerSetting(id).Mode == shield.ModeBlock {
		if err := shield.SetLayer(p, id, shield.ModeMonitor, ""); err != nil {
			return nil, err
		}
	}
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, e := range evs {
		if e.TempRuleID != "" {
			continue // a temporary rule has its own mode, whatever the page says
		}
		// The same order as in the proxy and the libraries: the most
		// specific setting decides, so only that one changes.
		call, _ := e.Detail["call"].(string)
		if id == shield.LayerApp && call != "" {
			if r := nearest(p, e, func(r shield.RouteMode) bool { return r.Calls[call] != "" }); r != nil {
				if r.Calls[call] == shield.ModeBlock {
					r.Calls[call] = shield.ModeMonitor
					add(shield.CallLabel(call) + " on " + page(*r))
				}
				continue
			}
		}
		if r := nearest(p, e, func(r shield.RouteMode) bool { return r.Mode != "" }); r != nil {
			if r.Mode == shield.ModeBlock {
				r.Mode = shield.ModeMonitor
				add(page(*r))
			}
			continue
		}
		if id == shield.LayerApp && p.Calls[call] == shield.ModeBlock {
			p.Calls[call] = shield.ModeMonitor
			add(shield.CallLabel(call))
		}
		for _, k := range []string{e.RuleID, string(e.Category)} {
			if p.Rules[k] == shield.ModeBlock {
				p.Rules[k] = shield.ModeMonitor
				add(rule(k))
			}
		}
	}
	return out, nil
}

// blocking lists what still blocks in a layer that only records.
func blocking(p *shield.Policy, id shield.Layer) []string {
	var out []string
	for _, r := range p.Routes {
		if r.Mode == shield.ModeBlock {
			out = append(out, page(r))
		}
		for _, c := range slices.Sorted(maps.Keys(r.Calls)) {
			if id == shield.LayerApp && r.Calls[c] == shield.ModeBlock {
				out = append(out, shield.CallLabel(c)+" on "+page(r))
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(p.Rules)) {
		if p.Rules[k] == shield.ModeBlock {
			out = append(out, rule(k))
		}
	}
	for _, c := range slices.Sorted(maps.Keys(p.Calls)) {
		if id == shield.LayerApp && p.Calls[c] == shield.ModeBlock {
			out = append(out, shield.CallLabel(c))
		}
	}
	return out
}

// nearest returns the longest route that covers an event and has the setting.
func nearest(p *shield.Policy, e shield.Event, has func(shield.RouteMode) bool) *shield.RouteMode {
	var best *shield.RouteMode
	for i := range p.Routes {
		r := &p.Routes[i]
		if has(*r) && covers(*r, e.Method, e.Path) && (best == nil || len(r.Path) > len(best.Path)) {
			best = r
		}
	}
	return best
}

func covers(r shield.RouteMode, method, path string) bool {
	if r.Method != "" && !strings.EqualFold(r.Method, method) {
		return false
	}
	base := strings.TrimSuffix(r.Path, "/")
	return base == "" || r.Path == path || path == base || strings.HasPrefix(path, base+"/")
}

func page(r shield.RouteMode) string { return "the page " + strings.TrimSpace(r.Method+" "+r.Path) }

func rule(k string) string {
	if c, ok := shield.ParseCategory(k); ok {
		return "the rules for " + c.Label()
	}
	return "the rule " + k
}
