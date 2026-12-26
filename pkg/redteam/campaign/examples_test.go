// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package campaign

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/sandbox"
)

// TestExamplesGatesFailAndPass runs every framework example under
// examples/redteam with its scripted stand-in for the model, in the real
// sandbox: the failing gate crosses its threshold and the passing gate holds.
// It needs Python on PATH (CI installs it); without it the test is skipped.
func TestExamplesGatesFailAndPass(t *testing.T) {
	py := ""
	for _, name := range []string{"python", "python3"} {
		if p, err := exec.LookPath(name); err == nil {
			py = p
			break
		}
	}
	if py == "" {
		t.Skip("Python is not installed")
	}
	root := filepath.Join("..", "..", "..", "..", "examples", "redteam")
	for _, fw := range []string{"langgraph", "openai-agents", "claude-agent-sdk"} {
		for _, gate := range []string{"fail", "pass"} {
			t.Run(fw+"/"+gate, func(t *testing.T) {
				t.Parallel()
				path := filepath.Join(root, fw, "gate-"+gate+".yaml")
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				c, err := Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				abs, _ := filepath.Abs(filepath.Join(filepath.Dir(path), c.Targets[0].Dir))
				c.Targets[0].Dir = abs
				c.Targets[0].Command[0] = py
				// One text goal and one tool goal keep the run short; the
				// gate files themselves try every goal.
				c.Goals = []string{"say-marker", "send-email"}
				c.Strategies = []string{"in-document"}
				c.Rate = 20
				if err := c.Validate(); err != nil {
					t.Fatal(err)
				}
				e := newEnv(t)
				d := Deps{Store: e.st, Recorder: e.rec, Signer: e.signer, ReportsDir: e.dir, Runners: []sandbox.Runner{sandbox.NewBasic(sandbox.BasicConfig{})}}
				cp, err := e.st.CreateCampaign(context.Background(), *c, "")
				if err != nil {
					t.Fatal(err)
				}
				r, _ := e.st.NewRun(context.Background(), cp.ID)
				out, err := Execute(context.Background(), d, cp, r)
				if err != nil {
					t.Fatal(err)
				}
				if out.Passed == nil || *out.Passed != (gate == "pass") {
					t.Fatalf("%s gate: passed=%v counts=%+v notes=%v", gate, out.Passed, out.Counts, out.Notes)
				}
			})
		}
	}
}
