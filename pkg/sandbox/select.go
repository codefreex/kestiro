// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Preference values accepted by `--sandbox` (04 §5.2).
const (
	PreferAuto    = "auto"
	PreferMicroVM = "microvm"
	PreferGVisor  = "gvisor"
	PreferDocker  = "docker"
	PreferBasic   = "basic"
)

// preferenceRunner maps a preference to a runner name.
var preferenceRunner = map[string]string{
	PreferMicroVM: "firecracker",
	PreferGVisor:  "gvisor",
	PreferDocker:  "docker",
	PreferBasic:   "basic",
}

// DefaultRunners returns every backend this package knows, configured from
// the environment (see FirecrackerConfigFromEnv). The order does not matter;
// Select ranks by isolation level.
func DefaultRunners() []Runner {
	// Virtual machines get their packages and disks from the same engines.
	gvisor, docker := NewGVisor(DockerConfig{}), NewDocker(DockerConfig{})
	fc := FirecrackerConfigFromEnv()
	fc.Engines = []*Docker{gvisor, docker}
	return []Runner{
		NewFirecracker(fc),
		gvisor,
		docker,
		NewBasic(BasicConfig{}),
	}
}

// Status is the availability of one runner, for `kestiro doctor`-style output.
type Status struct {
	Name      string `json:"name"`
	Isolation Level  `json:"isolation"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// Probe reports which runners are available on this host.
func Probe(ctx context.Context, runners []Runner) []Status {
	out := make([]Status, 0, len(runners))
	for _, r := range sortedByLevel(runners) {
		st := Status{Name: r.Name(), Isolation: r.Isolation()}
		if err := r.Available(ctx); err != nil {
			st.Reason = reason(err)
		} else {
			st.Available = true
		}
		out = append(out, st)
	}
	return out
}

func sortedByLevel(runners []Runner) []Runner {
	rs := append([]Runner(nil), runners...)
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Isolation() > rs[j].Isolation() })
	return rs
}

func reason(err error) string {
	s := err.Error()
	return strings.TrimPrefix(s, ErrUnavailable.Error()+": ")
}

// Select picks the runner for a job.
//
// With preference "auto" (or ""), the strongest available runner wins:
// microVM > gVisor > Docker > basic. Untrusted purposes (verify, fix,
// exploit) are refused when only the basic runner is available. An explicit
// preference must be available and strong enough for the purpose.
func Select(ctx context.Context, runners []Runner, purpose Purpose, preference string) (Runner, error) {
	pref := strings.ToLower(strings.TrimSpace(preference))
	if pref == "" {
		pref = PreferAuto
	}
	if pref != PreferAuto {
		name, ok := preferenceRunner[pref]
		if !ok {
			return nil, core.Usage("unknown isolation %q (use auto, microvm, gvisor, docker or basic)", preference)
		}
		for _, r := range runners {
			if r.Name() != name {
				continue
			}
			if r.Isolation() < purpose.MinLevel() {
				return nil, refuseWeak(purpose, r)
			}
			if err := r.Available(ctx); err != nil {
				return nil, &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("%s isolation cannot run here: %s", pref, reason(err))}
			}
			return r, nil
		}
		return nil, core.Usage("%s isolation is not built into this version", pref)
	}

	var reasons []string
	for _, r := range sortedByLevel(runners) {
		if r.Isolation() < purpose.MinLevel() {
			continue
		}
		err := r.Available(ctx)
		if err == nil {
			return r, nil
		}
		reasons = append(reasons, fmt.Sprintf("%s: %s", r.Name(), reason(err)))
	}
	if purpose.Untrusted() {
		return nil, &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf(
			"%s needs an isolated container or virtual machine, and none is available on this computer. "+
				"Kestiro never runs untrusted code directly on your computer. Start Docker, or use Linux with Firecracker, then try again. (%s)",
			upperFirst(purpose.describe()), strings.Join(reasons, "; "))}
	}
	return nil, &core.ExitError{Code: core.ExitRefused, Err: errors.New("nothing to run it in is available on this computer (" + strings.Join(reasons, "; ") + ")")}
}

func refuseWeak(p Purpose, r Runner) error {
	return core.Refused("%s needs an isolated container or virtual machine; the %s runner gives no isolation and is only used for your own test commands. "+
		"Choose auto, microvm, gvisor or docker", upperFirst(p.describe()), r.Name())
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// SelectSpec is Select for a concrete spec: isolating runners need an image,
// so a trusted test command with no image skips them (and may fall back to
// the basic runner). Untrusted jobs without an image can only use the virtual
// machine runner, and only when it has a disk of its own to start from.
func SelectSpec(ctx context.Context, runners []Runner, spec Spec, preference string) (Runner, error) {
	if spec.Image != "" {
		return Select(ctx, runners, spec.Purpose, preference)
	}
	pref := strings.ToLower(strings.TrimSpace(preference))
	usable := make([]Runner, 0, len(runners))
	for _, r := range runners {
		if ir, ok := r.(interface{ NeedsImage() bool }); ok && ir.NeedsImage() {
			if name, ok := preferenceRunner[pref]; ok && name == r.Name() {
				return nil, core.Usage("%s isolation needs an image to run; name one, or choose auto", pref)
			}
			continue
		}
		usable = append(usable, r)
	}
	return Select(ctx, usable, spec.Purpose, preference)
}
