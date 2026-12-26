// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// The context score of every finding asks here what is known about attacks
// (CMP-004).
func init() {
	findings.Attacks = func(ctx context.Context, db *store.DB, id string) (findings.Attack, bool) {
		d := Open(db)
		a, err := d.Get(ctx, id)
		if err != nil { // no advisory record: the CVE may still be on a list
			a = &Advisory{ID: canonicalID(id), Aliases: []string{canonicalID(id)}}
			if err := d.enrich(ctx, a); err != nil {
				return findings.Attack{}, false
			}
		}
		var out findings.Attack
		if a.KEV != nil {
			out.Since, out.Ransomware = a.KEV.DateAdded, a.KEV.KnownRansomware
			if out.Since == "" {
				out.Since = "an unknown day"
			}
		}
		if a.EPSS != nil {
			out.Likelihood, out.Date = a.EPSS.Score, a.EPSS.Date
		}
		return out, out.Since != "" || out.Likelihood > 0
	}
}

// rescore brings the scores of the stored findings up to date after new
// attack data came in. A failure is not one of the sync: the next scan
// scores the findings again.
func (d *DB) rescore(ctx context.Context) {
	_, _ = findings.New(d.db, findings.Options{}).PrioritizeAll(ctx)
}
