// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validation

import (
	"context"
	"errors"
	"strings"

	"github.com/codefreex/kestiro/pkg/notify"
)

// Publish queues an alert once per channel that wants its type.
type Publish func(ctx context.Context, key string, e notify.Event) (int, error)

// ToPeople sends the alerts of protection tests and wrong-alarm limits. They
// belong to "Protection changes", which a new channel does not get. That
// protection stopped blocking, or that a scheduled test found or did nothing,
// has to reach people who never opened that choice. So it is offered a second
// time as the kind every channel starts with: attacks, or scheduled jobs. A
// channel takes the same key only once, so nobody gets it twice.
func ToPeople(send Publish) func(ctx context.Context, key string, e notify.Event) error {
	return func(ctx context.Context, key string, e notify.Event) error {
		_, err := send(ctx, key, e)
		also := ""
		switch {
		case strings.HasPrefix(key, "wrong-alarms:"):
			also = notify.EventAttackSeen
		case strings.HasPrefix(key, "protection-schedule:"):
			also = notify.EventJobFailed
		case strings.HasPrefix(key, "protection-scheduled-test:"):
			also = notify.EventJobResult
		default:
			return err // a person started this test and sees the result
		}
		e.Type = also
		_, err2 := send(ctx, key, e)
		return errors.Join(err, err2)
	}
}
