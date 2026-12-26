// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/codefreex/kestiro/pkg/offline"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/ti"
)

// offlineData joins the advisory store with the lists kept for checking
// without a connection.
func offlineData(d *ti.DB, app *App) *offline.DB {
	o := offline.Open(app.db)
	o.TI = d
	return o
}

// offlineAdvisories answers a scan with --offline from what is stored on this
// computer: imported lists first, then the scanner's own cache.
func offlineAdvisories(ctx context.Context, app *App) deps.Source {
	cache := &deps.OSV{CacheDir: scan.DefaultCacheDir(), Offline: true}
	d, err := intelDB(ctx, app)
	if err != nil {
		app.Infof("Warning: the stored advisory lists cannot be read: %v", err)
		return cache
	}
	return &offline.Source{DB: offlineData(d, app), Next: cache}
}

// syncWholeLists stores the complete lists of whole ecosystems.
func syncWholeLists(ctx context.Context, app *App, d *ti.DB, names []string) error {
	eco, err := offline.ParseEcosystems(names)
	if err != nil {
		return err
	}
	lists, err := offlineData(d, app).Download(ctx, &offline.Downloader{Progress: func(s string) { app.Infof("%s", s) }}, eco)
	if err != nil {
		return err
	}
	// The short list of flaws that are being exploited decides what is urgent.
	exploited := 0
	if on, err := d.SourceEnabled(ctx, ti.SourceKEV); err != nil {
		return err
	} else if on {
		feed, err := intelFetcher(app).KEV(ctx)
		if err != nil {
			return fmt.Errorf("the list of exploited flaws: %w", err)
		}
		if _, err := d.Ingest(ctx, feed); err != nil {
			return err
		}
		exploited = len(feed.KEV)
	}
	return app.Print(map[string]any{"complete_ecosystems": lists, "known_exploited": exploited}, func(w io.Writer) {
		printOfflineLists(w, lists)
		if exploited > 0 {
			fmt.Fprintf(w, "Known to be exploited: %d flaws\n", exploited)
		}
		fmt.Fprintln(w, "For a computer without internet access: kestiro coverage intel export FOLDER")
	})
}

func printOfflineLists(w io.Writer, lists []offline.Coverage) {
	for _, l := range lists {
		fmt.Fprintf(w, "Complete list: %s, %d advisories, as of %s\n", l.Name, l.Records, l.AsOf.Format("2 January 2006"))
	}
}
