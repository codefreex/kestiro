// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"time"

	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// EffectiveMode is the mode a coding-agent hook call is decided in right
// now, built the same way a hook call builds it: monitor while the hooks are
// paused; otherwise enforce when the built-in starter runs in enforce mode or
// a signed coding-agent policy (hooks.yaml, hooks-central.yaml) enforces.
// An unsigned or broken policy file never makes it enforce. p are Guard's
// files (guard.DefaultPaths); the coding-agent policy paths are derived
// from them.
func EffectiveMode(d Dir, p guard.Paths, now time.Time) policy.Mode {
	st, err := LoadState(d)
	if err != nil || st == nil {
		return policy.Monitor
	}
	if st.Paused(now) {
		return policy.Monitor
	}
	starter, err := CompileStarter(st.Mode, st.DeleteThreshold)
	if err != nil {
		return policy.Monitor
	}
	layers := []*policy.Compiled{starter}
	hp := HookPolicyPaths(p)
	if exists(hp.Policy) || exists(hp.Central) {
		if extra, err := loadExtra(hp); err == nil {
			layers = append(layers, extra...)
		}
	}
	return policy.NewSet(layers...).Mode()
}
