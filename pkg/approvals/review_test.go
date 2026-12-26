// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// A stuck notification channel must not hold up the request (a held agent
// call waits on it). The request is still created and valid.
func TestStuckNotifierDoesNotBlockRequest(t *testing.T) {
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var notifyErr error
	stuck := NotifierFunc{ChannelName: "stuck", F: func(ctx context.Context, r Record) error {
		<-ctx.Done() // a channel that never answers
		return ctx.Err()
	}}
	svc := New(db, Options{Notifiers: []Notifier{stuck}, NotifyTimeout: 50 * time.Millisecond,
		OnNotifyError: func(_ string, err error) { notifyErr = err }})
	start := time.Now()
	rec, err := svc.Request(context.Background(), Request{Source: SourceGuard, What: "Call crm.update", Target: "crm", Who: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("request waited %v for a stuck channel", took)
	}
	if !errors.Is(notifyErr, context.DeadlineExceeded) {
		t.Fatalf("the failed delivery was not reported: %v", notifyErr)
	}
	if got, err := svc.Get(context.Background(), rec.ID); err != nil || got.Status != StatusPending {
		t.Fatalf("request not stored: %+v %v", got, err)
	}
}
