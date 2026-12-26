// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package runlog

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
)

func TestRecordAndGet(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	res := sandbox.Result{ID: "sbx_1", Runner: "docker", Isolation: sandbox.LevelContainer, Image: "busybox",
		Network: sandbox.NetworkNone, ExitCode: 137, OOMKilled: true, LimitHit: "memory",
		Stdout: []byte("token=abc123secret"), Started: time.Now(), Duration: 1500 * time.Millisecond}
	tests := []struct {
		name string
		id   string
		want error
	}{
		{"known", "sbx_1", nil},
		{"unknown", "sbx_2", ErrNotFound},
	}
	if _, err := Record(ctx, db, sandbox.PurposeVerify, res); err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Get(ctx, db, tc.id)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err %v want %v", err, tc.want)
			}
			if err != nil {
				return
			}
			if got.Runner != "docker" || got.Isolation != sandbox.LevelContainer || !got.OOMKilled || got.LimitHit != "memory" ||
				got.Purpose != sandbox.PurposeVerify || got.Duration != 1500*time.Millisecond || got.StdoutBytes != len(res.Stdout) {
				t.Fatalf("round trip mismatch: %+v", got)
			}
			if len(got.StdoutSHA256) != 64 {
				t.Fatalf("digest missing: %q", got.StdoutSHA256)
			}
		})
	}
	var n int
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sandbox_runs WHERE stdout_sha256 LIKE '%secret%'`).Scan(&n)
	if n != 0 {
		t.Fatal("output stored in clear")
	}
	if _, err := Record(ctx, db, sandbox.PurposeVerify, sandbox.Result{}); err == nil {
		t.Fatal("result without id accepted")
	}
}
