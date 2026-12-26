// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
)

// TestWatchedLeavesNoFile: the file that says the line was reached goes away
// with the run, also when the run is stopped or runs out of time.
func TestWatchedLeavesNoFile(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh here")
	}
	for name, tc := range map[string]struct {
		cmd  string
		stop time.Duration // the user stops the run
		time time.Duration
		says bool
	}{
		"done":        {`: > "$KESTIRO_LINE"; exit 3`, 0, time.Minute, true},
		"not reached": {`exit 0`, 0, time.Minute, false},
		"timed out":   {`: > "$KESTIRO_LINE"; sleep 60`, 0, 3 * time.Second, false},
		"stopped":     {`: > "$KESTIRO_LINE"; sleep 60`, 3 * time.Second, time.Minute, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir, temp, nonce := t.TempDir(), t.TempDir(), NewNonce()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.stop > 0 {
				time.AfterFunc(tc.stop, cancel)
			}
			r, err := sandbox.NewBasic(sandbox.BasicConfig{TempDir: temp}).Run(ctx, sandbox.Spec{Purpose: sandbox.PurposeTrustedTest,
				Cmd: watched([]string{"sh", "-c", tc.cmd}, nonce), WorkDir: sandbox.Mount{HostPath: dir, Mode: sandbox.MountCopy}, Timeout: tc.time})
			if err != nil && tc.stop == 0 {
				t.Fatal(err)
			}
			if got := strings.Contains(string(r.Stdout), lineMarker+nonce); got != tc.says {
				t.Errorf("says that the line was reached: %v\n%s%s", got, r.Stdout, r.Stderr)
			}
			if name == "done" && r.ExitCode != 3 {
				t.Errorf("exit code %d, want the command's own 3", r.ExitCode)
			}
			for _, d := range []string{dir, temp} {
				if left, _ := os.ReadDir(d); len(left) > 0 {
					t.Errorf("left in %s: %v", d, left)
				}
			}
			// The shell's own /tmp, which is another folder for Git Bash.
			if out, _ := exec.Command("sh", "-c", "ls -a /tmp /var/tmp 2>/dev/null | grep "+nonce).Output(); len(out) > 0 {
				t.Errorf("left in the temp folder: %s", out)
			}
		})
	}
}
