// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// TestWaitUntilExpiryAlwaysDenies: Wait that runs until a request's expiry
// returns it expired (denied), never still pending, wherever the expiry
// falls between the clock readings Wait takes. A clock that moves on with
// every reading puts the expiry at each position in turn.
func TestWaitUntilExpiryAlwaysDenies(t *testing.T) {
	ctx := context.Background()
	for _, step := range []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond, 5 * time.Millisecond, 7 * time.Millisecond} {
		for phase := 0; phase < 8; phase++ {
			t.Run(fmt.Sprintf("step %s phase %d", step, phase), func(t *testing.T) {
				var n atomic.Int64
				base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(phase) * step / 8)
				clock := func() time.Time { return base.Add(time.Duration(n.Add(1)) * step) }
				svc, _ := newService(t, Options{Now: clock, PollInterval: time.Millisecond})
				rec, err := svc.Request(ctx, Request{Source: SourceGuard, What: "Refund USD 90.00", Target: "stripe", Who: "billing-bot",
					Timeout: 30 * time.Millisecond})
				if err != nil {
					t.Fatal(err)
				}
				got, err := svc.Wait(ctx, rec.ID, 0)
				if err != nil {
					t.Fatal(err)
				}
				if got.Status != StatusExpired {
					t.Fatalf("Wait until expiry returned %s, want expired (denied)", got.Status)
				}
			})
		}
	}
}
