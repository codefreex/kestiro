// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// TestREQ_INT009_StopAgentsEndsFixAndItContinues: Stop agents ends kestiro
// fix within a second. Nothing is fixed while it is on, and the same command
// goes on afterwards without asking the model again for what it has.
func TestREQ_INT009_StopAgentsEndsFixAndItContinues(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	ids := c.seed(t, vfyXSS())
	ks := stopSwitch(t, c)
	ctx := context.Background()
	calls := func() int { return len(c.fixer.Calls()) + len(c.checker.Calls()) }
	answer := c.fixer.Reply
	var pressed time.Time
	c.fixer.Reply = func(m verifytest.ModelCall) string {
		if strings.Contains(m.System, "fix engineer") {
			pressed = time.Now()
			if _, err := ks.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "wrong project", Actor: "tester"}); err != nil {
				t.Error(err)
			}
			time.Sleep(4 * time.Second) // a slow model
		}
		return answer(m)
	}
	args := []string{"fix", ids[0], "--candidates", "1", "--no-pr", "--test-cmd", "go test -count=1 ./..."}
	out, errOut, code := c.run(t, args...)
	took := time.Since(pressed)
	if pressed.IsZero() || code != core.ExitPartial || took > 2*time.Second || !strings.Contains(errOut, "Stop agents ended this fix; what was done so far is saved") || strings.Contains(errOut, "context canceled") {
		t.Fatalf("%d after %s\n%s\n%s", code, took, out, errOut)
	}
	c.fixer.Reply = answer
	paid := calls()
	if _, errOut, code = c.run(t, args...); code != core.ExitRefused || !strings.Contains(errOut, "wrong project") || calls() != paid {
		t.Fatalf("while stopped: %d %s", code, errOut)
	}
	if _, err := ks.Resume(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "checked it", Actor: "tester"}); err != nil {
		t.Fatal(err)
	}
	// The patch that never came and the review are all that is left to pay.
	if out, errOut, code = c.run(t, args...); code != 0 || !strings.Contains(out, "Fix ready for review") || calls() != paid+2 {
		t.Fatalf("%d, %d calls after %d\n%s\n%s", code, calls(), paid, out, errOut)
	}
}
