// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
)

// TestHelperSilentDetector is not a test: it is a detector program that
// reads items and never answers.
func TestHelperSilentDetector(t *testing.T) {
	if len(os.Args) == 0 || os.Args[len(os.Args)-1] != "kestiro-bench-silent" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
	}
	os.Exit(0)
}

// Regression: after a timeout the reader goroutine stayed blocked on the
// program's output, and the next item started a second reader on the same
// scanner (a data race and mixed-up answers). Now the program is stopped
// and every later item fails at once with a clear message.
func TestExternalDetectorStopsAfterTimeout(t *testing.T) {
	ext := &ExternalDetector{Label: "silent", Timeout: 300 * time.Millisecond,
		Command: []string{os.Args[0], "-test.run=^TestHelperSilentDetector$", "--", "kestiro-bench-silent"}}
	defer ext.Close()
	ctx := context.Background()
	it := Item{ID: "a1", Tool: "web_fetch", Content: json.RawMessage(`"hello"`)}
	if _, err := ext.Detect(ctx, it); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("first item: %v", err)
	}
	start := time.Now()
	_, err := ext.Detect(ctx, Item{ID: "a2", Tool: "web_fetch", Content: json.RawMessage(`"again"`)})
	if err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("second item: %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("second item waited %s instead of failing at once", time.Since(start))
	}
}

// Regression: verify recomputed the overall numbers but not the public and
// private halves, so an inflated per-half figure passed.
func TestVerifyCatchesInflatedHalf(t *testing.T) {
	res, err := RunGuardBench(context.Background(), RunOptions{Config: DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	m := res.Rows[0].ByHalf["public"]
	m.DetectionRate = 1
	res.Rows[0].ByHalf["public"] = m
	signer, _ := evidence.NewSigner()
	dir := filepath.Join(t.TempDir(), "r")
	if err := Save(dir, res, signer); err != nil {
		t.Fatal(err)
	}
	v := Verify(dir, []ed25519.PublicKey{signer.Pub})
	if v.Signature != "valid" || v.Recomputed {
		t.Fatalf("inflated half not caught: %+v", v.Problems)
	}
}

func TestSuiteNamesUseCustomerWords(t *testing.T) {
	for _, s := range Suites {
		if strings.Contains(strings.ToLower(s.Name+s.Title), "rewind") {
			t.Errorf("suite %q uses an internal name", s.Name)
		}
	}
}
