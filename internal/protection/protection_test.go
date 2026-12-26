// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protection

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/pkgfw"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
)

func open(t *testing.T) Store {
	t.Helper()
	home := t.TempDir()
	db, err := store.Open(t.Context(), filepath.Join(home, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return Store{DB: db.DB, Home: home, Actor: "tester"}
}

func layer(t *testing.T, s Store, id shield.Layer) Layer {
	t.Helper()
	ls, err := s.Layers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ls, func(l Layer) bool { return l.ID == id })
	return ls[i]
}

// TestREQ_IRD005_ASensorWithItsOwnSettingsIsNamed: the sensor service runs as
// root and may use another folder. Then a change made here would do nothing.
func TestREQ_IRD005_ASensorWithItsOwnSettingsIsNamed(t *testing.T) {
	s := open(t)
	old := sensorUnitDir
	defer func() { sensorUnitDir = old }()
	sensorUnitDir = t.TempDir()
	note := func() string { return layer(t, s, shield.LayerHost).Note }
	if n := note(); n != "" {
		t.Fatalf("no service is installed: %s", n)
	}
	exe, _ := filepath.Abs("kestiro")
	other := t.TempDir()
	for home, want := range map[string]bool{s.Home: false, other: true} {
		if _, err := shield.InstallSensorUnit(sensorUnitDir, exe, home); err != nil {
			t.Fatal(err)
		}
		if n := note(); strings.Contains(n, home) != want || (n == "") == want {
			t.Errorf("service in %s, console in %s: %q", home, s.Home, n)
		}
	}
}

// TestREQ_IRD005_EveryLayerHasOneSettingThatItsProgramUses changes each
// layer in the one place and reads the setting where the program reads it.
func TestREQ_IRD005_EveryLayerHasOneSettingThatItsProgramUses(t *testing.T) {
	s, ctx := open(t), t.Context()
	want := map[shield.Layer][2]string{ // the safe defaults
		shield.LayerEdge: {"monitor", "keep"}, shield.LayerApp: {"monitor", "keep"}, shield.LayerHost: {"monitor", "keep"},
		shield.LayerAgents: {"monitor", "block_changes"}, shield.LayerPackages: {"block", "monitor"},
	}
	ls, err := s.Layers(ctx)
	if err != nil || len(ls) != len(want) {
		t.Fatalf("%d layers, %v", len(ls), err)
	}
	for _, l := range ls {
		if w := want[l.ID]; string(l.Mode) != w[0] || l.WhenAway != w[1] || l.Start == "" || l.Name == "" {
			t.Errorf("%s starts with %s and %s", l.ID, l.Mode, l.WhenAway)
		}
	}

	// Agents: the hooks read their own file, which must change with it.
	if err := s.SetLayer(ctx, shield.LayerAgents, shield.ModeBlock, ""); err != nil {
		t.Fatal(err)
	}
	st, err := hooks.LoadState(s.hooksDir())
	if err != nil || st.Mode != policy.Enforce || layer(t, s, shield.LayerAgents).Mode != shield.ModeBlock {
		t.Fatalf("hooks: %v %v", st.Mode, err)
	}
	if err := s.SetLayer(ctx, shield.LayerAgents, "", shield.AwayMonitor); err == nil {
		t.Fatal("agents must refuse changes when Guard is away")
	}
	if a := layer(t, s, shield.LayerAgents).WhenAway; a != shield.AwayBlockChanges {
		t.Fatalf("agents start with %q", a)
	}
	for _, away := range []string{shield.AwayBlock, shield.AwayBlockChanges, shield.AwayBlock} {
		if err := s.SetLayer(ctx, shield.LayerAgents, "", away); err != nil {
			t.Fatal(err)
		}
		st, err := hooks.LoadState(s.hooksDir())
		if err != nil || st.AwayBlockAll != (away == shield.AwayBlock) || st.Mode != policy.Enforce || layer(t, s, shield.LayerAgents).WhenAway != away {
			t.Fatalf("agents set to %q: %+v %v", away, st, err)
		}
	}

	// Packages: watch only, and refuse when the release date is unknown.
	mal := pkgfw.Package{Ecosystem: pkgfw.NPM, Name: "left-pad", Version: "9.9.9"}
	decide := func(flag *bool) pkgfw.Decision {
		p, err := s.Packages(ctx, pkgfw.DefaultPolicy(), flag)
		if err != nil {
			t.Fatal(err)
		}
		return (&pkgfw.Checker{Live: func() pkgfw.Policy { return p }}).Decide(mal)
	}
	if d := decide(nil); d.Verdict == pkgfw.Block {
		t.Fatalf("an unknown release date is let through by default: %+v", d)
	}
	if err := s.SetLayer(ctx, shield.LayerPackages, "", shield.AwayBlock); err != nil {
		t.Fatal(err)
	}
	if d := decide(nil); d.Verdict != pkgfw.Block {
		t.Fatalf("the choice to refuse has no effect: %+v", d)
	}
	no := false
	if d := decide(&no); d.Verdict == pkgfw.Block {
		t.Fatalf("a flag on the command line must win: %+v", d)
	}
	if err := s.SetLayer(ctx, shield.LayerPackages, shield.ModeMonitor, ""); err != nil {
		t.Fatal(err)
	}
	if d := decide(nil); d.Verdict != pkgfw.Warn {
		t.Fatalf("watch-only refuses: %+v", d)
	}
	if err := s.SetLayer(ctx, shield.LayerPackages, shield.ModeOff, ""); err == nil {
		t.Fatal("the package firewall is stopped by stopping it, not by a mode")
	}
}

func TestSettingsKeyStaysTheSame(t *testing.T) {
	s := open(t)
	a, err := s.SettingsKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.SettingsKey()
	if err != nil || !a.Equal(b) {
		t.Fatalf("the key changed: %v", err)
	}
}

// TestREQ_MON002_EverySetupLeadsToALibrary: each line a customer copies
// names files that are really there.
func TestREQ_MON002_EverySetupLeadsToALibrary(t *testing.T) {
	root := filepath.Join("..", "..", "..", "sdks")
	if _, err := os.Stat(root); err != nil {
		t.Skip("the libraries are not next to this module")
	}
	for id, files := range map[string][]string{
		"node": {"register.js", "src/next.js", "index.d.ts"}, "python": {"kestiro_protect/__init__.py", "pyproject.toml"}, "php": {"register.php", "composer.json"},
		"go": {"go.mod", "http.go"}, "java": {"pom.xml"}, "dotnet": {"src/Kestiro.Protect/Kestiro.Protect.csproj"}, "ruby": {"kestiro-protect.gemspec", "lib/kestiro/protect.rb"},
	} {
		s, ok := SetupFor(id)
		if !ok || !strings.Contains(s.Install, "sdks/"+id) || len(s.Watches) < 5 || s.Code == "" {
			t.Errorf("%s: %+v", id, s)
		}
		for _, f := range append(files, "LICENSE", "README.md") {
			if _, err := os.Stat(filepath.Join(root, id, f)); err != nil {
				t.Errorf("%s: %v", id, err)
			}
		}
	}
	if len(Setups) != 7 {
		t.Errorf("%d setups, want 7", len(Setups))
	}
}
