// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"

	"github.com/codefreex/kestiro/pkg/sandbox"
)

// PackagesFor installs the packages of the project part that file belongs
// to, with the same settings and registries as for a proof, so that a run of
// another kind (fuzzing) can start from them with no network. env is what
// that run needs on top of its own settings; own lists the names the package
// step already sets. It returns nil when the project needs no packages.
func (s *Sandbox) PackagesFor(ctx context.Context, r sandbox.Runner, root, file string, offline bool) (p *sandbox.Prepared, env map[string]string, own []string, err error) {
	l := DetectLang(root, file)
	if !l.Plan.NeedsPackages || l.Name == "" || l.Name == "unknown" {
		return nil, nil, nil, nil
	}
	pr, err := sandbox.AsPreparer(ctx, r)
	if err != nil {
		return nil, nil, nil, err
	}
	ps, err := s.ForLang(l).prepareSpec(ctx, RunSpec{Purpose: sandbox.PurposeVerify, Dir: root, Lang: l, Network: !offline})
	if err != nil {
		return nil, nil, nil, err
	}
	s.logf("Installing the packages of %s, or using the ones already installed", l.Plan.Describe())
	if p, err = pr.Prepare(ctx, ps); err != nil {
		return nil, nil, nil, packagesError(l, err)
	}
	for k := range ps.Env {
		own = append(own, k)
	}
	return p, l.Plan.OfflineEnv, own, nil
}
