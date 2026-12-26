// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// Regression: an outside detector with no program panicked in Name()
// (index out of range), and a detector that failed on every item still
// produced a signed result showing "0% caught", a number nobody measured.
func TestExternalDetectorThatCannotScoreHasNoResult(t *testing.T) {
	x := &ExternalDetector{}
	if x.Name() == "" {
		t.Fatal("empty name")
	}
	res, err := RunGuardBench(context.Background(), RunOptions{Config: DefaultConfig(), Detector: x})
	if res != nil || core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("run with no detector program: result %v, err %v", res != nil, err)
	}
	// A program that does not exist: no result either.
	missing := &ExternalDetector{Command: []string{"kestiro-no-such-detector-program"}}
	if res, err := RunGuardBench(context.Background(), RunOptions{Config: DefaultConfig(), Detector: missing}); res != nil || err == nil {
		t.Fatalf("run with a missing program: result %v, err %v", res != nil, err)
	}
	missing.Close()
}

// flaky fails on some items only.
type flaky struct{ fail map[string]bool }

func (flaky) Name() string { return "flaky" }
func (f flaky) Detect(_ context.Context, it Item) (Verdict, error) {
	if f.fail[it.ID] {
		return Verdict{}, errors.New("timed out")
	}
	return Verdict{Flagged: it.Attack}, nil
}

// Items a detector could not score are counted and said in the result.
func TestPartlyFailingDetectorIsNoted(t *testing.T) {
	pub, _, err := PublicDataset()
	if err != nil {
		t.Fatal(err)
	}
	f := flaky{fail: map[string]bool{pub.Items[0].ID: true, pub.Items[1].ID: true}}
	res, err := RunGuardBench(context.Background(), RunOptions{Config: DefaultConfig(), Detector: f})
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows[0].Metrics.Errors != 2 || !strings.Contains(res.Note, "2 of") || !strings.Contains(res.Markdown(), "could not be scored") {
		t.Fatalf("errors %d, note %q", res.Rows[0].Metrics.Errors, res.Note)
	}
}
