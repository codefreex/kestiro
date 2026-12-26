// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"

	"github.com/codefreex/kestiro/pkg/posture"
)

// CloudFrom reads backups from the connected cloud accounts.
func CloudFrom(open func(context.Context) (*posture.Engine, error)) func(context.Context, string, string) (CloudBackups, error) {
	return func(ctx context.Context, account, resource string) (CloudBackups, error) {
		e, err := open(ctx)
		if err != nil {
			return CloudBackups{}, err
		}
		c, err := e.Backups(ctx, account, resource)
		if err != nil {
			return CloudBackups{}, err
		}
		out := CloudBackups{Elsewhere: c.Elsewhere, Automatic: c.Automatic, KeepDays: c.KeepDays, Known: map[string]bool{"elsewhere": true}}
		for _, x := range c.Copies {
			out.Copies = append(out.Copies, Copy{Name: x.Name, Size: x.Size, At: x.At, Unfinished: x.Unfinished})
		}
		return out, nil
	}
}
