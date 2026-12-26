// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import "testing"

func TestREQ_IRD005_LoweringProtectionIsNoticed(t *testing.T) {
	fresh := func() Policy {
		return Policy{Mode: ModeMonitor, Calls: map[string]Mode{"sql": ModeBlock},
			Routes: []RouteMode{{Path: "/admin", Mode: ModeBlock}, {Path: "/pay", Method: "POST", Calls: map[string]Mode{"shell": ModeBlock}}}}
	}
	base := fresh()
	set := func(change func(*Policy) error) *Policy {
		p := fresh()
		if err := change(&p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	for name, c := range map[string]struct {
		change func(*Policy) error
		want   bool
	}{
		"one more call blocks":           {func(p *Policy) error { return SetCallMode(p, "web", "", "", ModeBlock) }, false},
		"one call only records":          {func(p *Policy) error { return SetCallMode(p, "sql", "", "", ModeMonitor) }, true},
		"one call is off":                {func(p *Policy) error { return SetCallMode(p, "file", "", "", ModeOff) }, true},
		"a route is off":                 {func(p *Policy) error { return SetMode(p, "/health", "", ModeOff) }, true},
		"the block of a route goes":      {func(p *Policy) error { ClearMode(p, "/admin", ""); return nil }, true},
		"a call on a route goes":         {func(p *Policy) error { ClearCallMode(p, "shell", "/pay", "POST"); return nil }, true},
		"a new route blocks":             {func(p *Policy) error { return SetMode(p, "/api", "", ModeBlock) }, false},
		"a route records where sql did":  {func(p *Policy) error { return SetMode(p, "/shop", "", ModeMonitor) }, true},
		"the same again changes nothing": {func(p *Policy) error { return SetMode(p, "/admin", "", ModeBlock) }, false},
	} {
		if got := base.Weakens(set(c.change), ModeMonitor); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// Harmless for an app that records, but not for one that blocks.
	next := set(func(p *Policy) error { return SetCallMode(p, "web", "", "", ModeMonitor) })
	if base.Weakens(next, ModeMonitor) || !base.Weakens(next, ModeMonitor, ModeBlock) {
		t.Error("an app with a stricter mode of its own was forgotten")
	}
}

func TestREQ_IRD005_LoweringAnyLayerIsNoticed(t *testing.T) {
	fresh := func() Policy {
		return Policy{Mode: ModeBlock, Rules: map[string]Mode{"bot.scanner": ModeOff}, FailClosed: true, RateLimit: RateLimit{Enabled: true},
			Routes: []RouteMode{{Path: "/", Method: "POST", Mode: ModeBlock}},
			Layers: map[Layer]LayerSetting{LayerApp: {Mode: ModeMonitor}, LayerPackages: {WhenAway: AwayBlock}}}
	}
	for name, c := range map[string]struct {
		change func(*Policy) error
		want   bool
	}{
		"nothing":                         {func(p *Policy) error { return nil }, false},
		"the proxy only records":          {func(p *Policy) error { return SetMode(p, "", "", ModeMonitor) }, true},
		"a rule is off":                   {func(p *Policy) error { return SetMode(p, "sqli", "", ModeOff) }, true},
		"one rule of a kind only records": {func(p *Policy) error { return SetMode(p, "xss.script", "", ModeMonitor) }, true},
		"no rate limit":                   {func(p *Policy) error { p.RateLimit.Enabled = false; return nil }, true},
		"large bodies pass":               {func(p *Policy) error { p.FailClosed = false; return nil }, true},
		"a rule is back":                  {func(p *Policy) error { ClearMode(p, "bot.scanner", ""); return nil }, false},
		"the app layer blocks":            {func(p *Policy) error { return SetLayer(p, LayerApp, ModeBlock, "") }, false},
		"packages only record":            {func(p *Policy) error { return SetLayer(p, LayerPackages, ModeMonitor, "") }, true},
		"packages pass while away":        {func(p *Policy) error { return SetLayer(p, LayerPackages, "", AwayMonitor) }, true},
		"the sensor blocks":               {func(p *Policy) error { return SetLayer(p, LayerHost, ModeBlock, "") }, false},
		"a call in an app is off":         {func(p *Policy) error { return SetCallMode(p, "sql", "", "", ModeOff) }, true},
	} {
		p, next := fresh(), fresh()
		if err := c.change(&next); err != nil {
			t.Fatal(name, err)
		}
		if got := p.Lowers(&next); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A rule that is off counts even where a route blocks everything.
	p, next := fresh(), fresh()
	p.Routes, next.Routes = []RouteMode{{Path: "/", Mode: ModeBlock}}, []RouteMode{{Path: "/", Mode: ModeBlock}}
	if SetMode(&next, "sqli", "", ModeOff); !p.Lowers(&next) {
		t.Error("a rule was turned off behind a route's setting")
	}
}
