// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package ti

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_ENT013_BulkStoresTheSame: storing in bulk gives exactly what one
// feed after the other gives, lets other parts of Kestiro write meanwhile, and
// leaves the shared connections as they were.
func TestREQ_ENT013_BulkStoresTheSame(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	feeds := func() []*Feed {
		var out []*Feed
		for part := range 4 {
			f := &Feed{Source: SourceOSV}
			for i := range 200 {
				n := part*150 + i // the parts overlap
				f.Advisories = append(f.Advisories, Advisory{ID: fmt.Sprintf("GHSA-%04d", n), Aliases: []string{fmt.Sprintf("CVE-2026-%04d", n)}, Summary: fmt.Sprintf("part %d", part),
					Sources: []string{SourceOSV}, Affected: []Affected{{Ecosystem: EcoNPM, Package: fmt.Sprintf("p%d", n%37)}}})
			}
			out = append(out, f)
		}
		return out
	}
	load := func(path string, bulk bool) (*DB, *store.DB) {
		t.Helper()
		sdb, err := store.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sdb.Close() })
		d := &DB{db: sdb, Now: func() time.Time { return at }}
		save := func(d *DB) error {
			for i, f := range feeds() {
				if _, err := d.Ingest(ctx, f); err != nil {
					return err
				}
				// What Guard or a scan does at the same time.
				if path != ":memory:" {
					if err := Open(sdb).SetSourceEnabled(ctx, SourceKEV, i%2 == 0); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if bulk {
			err = d.Bulk(ctx, save)
		} else {
			err = save(d)
		}
		if err != nil {
			t.Fatal(err)
		}
		return d, sdb
	}
	dir := t.TempDir()
	want, _ := load(filepath.Join(dir, "a.db"), false)
	all, err := want.All(ctx)
	if err != nil || len(all) != 650 {
		t.Fatalf("%d %v", len(all), err)
	}
	for _, path := range []string{filepath.Join(dir, "b.db"), ":memory:"} {
		got, sdb := load(path, true)
		have, err := got.All(ctx)
		if err != nil || !reflect.DeepEqual(have, all) {
			t.Fatalf("%s: %d advisories, %v", path, len(have), err)
		}
		p7w, _ := want.ForPackage(ctx, EcoNPM, "p7")
		if p7, err := got.ForPackage(ctx, EcoNPM, "p7"); err != nil || len(p7) == 0 || !reflect.DeepEqual(p7, p7w) {
			t.Errorf("%s: %d of p7, %v", path, len(p7), err)
		}
		if path == ":memory:" {
			continue
		}
		var log, cache int
		if err := sdb.QueryRow(`PRAGMA wal_autocheckpoint`).Scan(&log); err != nil || log != 1000 {
			t.Errorf("the log setting stayed %d %v", log, err)
		}
		if err := sdb.QueryRow(`PRAGMA cache_size`).Scan(&cache); err != nil || cache != -2000 {
			t.Errorf("the memory setting stayed %d %v", cache, err)
		}
		if st, err := os.Stat(path + "-wal"); err == nil && st.Size() > 1<<20 {
			t.Errorf("a log of %d bytes was left", st.Size())
		}
	}
	stop := errors.New("stop")
	if err := want.Bulk(ctx, func(*DB) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("the error was lost: %v", err)
	}
}
