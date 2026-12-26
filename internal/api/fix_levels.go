// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/store"
)

// FixLevels reads the automation levels that the person chose in the console.
// Commands that act by themselves obey the same ones.
func FixLevels(ctx context.Context, db *store.DB) (deliver.Levels, error) {
	a, _, err := (&Server{o: Options{DB: db}}).automation(ctx)
	if err != nil {
		return deliver.Levels{}, err
	}
	out := deliver.Levels{Env: map[string]autonomy.Level{}}
	for _, e := range a.Environments {
		out.Env[e.Environment] = autonomy.Level(e.Level)
		if e.Environment == "production" && e.Raised != nil && autonomy.Level(e.MaxLevel) > autonomy.ProductionMax {
			out.Config.ProductionRaise = &autonomy.Raise{To: autonomy.Level(e.MaxLevel), By: e.Raised.By.Name, Role: "owner", Reason: e.Raised.Reason}
		}
	}
	return out, nil
}
