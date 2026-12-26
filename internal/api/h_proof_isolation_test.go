// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"testing"

	"github.com/codefreex/kestiro/pkg/sandbox"
)

// A proof says how strong its isolation really was, and Status names the
// strongest one on this computer instead of calling everything a container.
func TestREQ_ENT010_IsolationIsReportedAsItIs(t *testing.T) {
	packages := map[string]any{"registries": []any{"pypi.org", "files.pythonhosted.org"}}
	for _, c := range []struct {
		sb   map[string]any
		want string
	}{
		{map[string]any{"isolation": "virtual machine", "network": "none"}, " It ran in a virtual machine of its own with the network off."},
		{map[string]any{"isolation": "container with a separate kernel", "network": "none"}, " It ran in a container with a system kernel of its own with the network off."},
		{map[string]any{"isolation": "container", "network": "none", "packages": packages},
			" It ran in a locked-down container with the network off. The project's packages came from pypi.org, files.pythonhosted.org in a separate step before it."},
		{map[string]any{"isolation": "virtual machine", "network": "none", "packages": map[string]any{"registries": []any{"pypi.org"}, "isolation": "container"}},
			" It ran in a virtual machine of its own with the network off. The project's packages came from pypi.org in a separate step before it, in a locked-down container."},
		{map[string]any{"isolation": "container", "network": "egress-allowlist"}, " It ran in a locked-down container."},
		{map[string]any{"isolation": "container", "network": "none", "note": "x"},
			" It ran in a locked-down container with the network off. Stronger isolation is available on this computer, but it cannot install this project's packages."},
		{map[string]any{"isolation": "something else"}, ""},
	} {
		if got := isolationNote(c.sb); got != c.want {
			t.Errorf("%v\ngot  %q\nwant %q", c.sb, got, c.want)
		}
	}
	if got := controlNote(map[string]any{"control": map[string]any{"reached": true}}); got != " A second run showed that the test goes through the reported line." {
		t.Errorf("control: %q", got)
	}
	for _, r := range []map[string]any{nil, {"control": map[string]any{"reached": false, "exit_code": 2}}} {
		if got := controlNote(r); got != "" {
			t.Errorf("%v: %q", r, got) // a copy that did not build says nothing
		}
	}
	e := newTestEnv(t)
	for level, kind := range map[sandbox.Level]string{sandbox.LevelMicroVM: "microvm", sandbox.LevelUserKernel: "separate_kernel", sandbox.LevelContainer: "container"} {
		e.srv.sandboxMu.Lock()
		e.srv.sandboxRes = []sandbox.Status{{Name: "docker", Isolation: sandbox.LevelContainer, Available: true}, {Name: "x", Isolation: level, Available: true},
			{Name: "firecracker", Isolation: sandbox.LevelMicroVM, Reason: "no KVM"}}
		e.srv.sandboxAt = e.srv.now()
		e.srv.sandboxMu.Unlock()
		if got := e.srv.sandboxInfo(t.Context()); !got.Available || got.Kind != kind {
			t.Errorf("%s: %+v, want %s", level, got, kind)
		}
	}
}
