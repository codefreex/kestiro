// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// Two verify commands on one project at the same time: what each of them
// still has to check is kept, and what each of them finished is gone.
func TestTwoVerifyCommandsKeepTheirOwnList(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "k.db")
	open := func() *vfyEnv {
		db, err := store.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return &vfyEnv{db: db, project: &findings.Project{ID: "prj_1"}}
	}
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for w := 0; w < 4; w++ {
		env := open()
		wg.Add(1)
		go func() {
			defer wg.Done()
			var refs []string
			for i := 0; i < 5; i++ {
				refs = append(refs, fmt.Sprintf("KST-%d%d", w, i))
			}
			q, err := vfyOpenQueue(ctx, env, refs)
			if err != nil {
				errs <- err
				return
			}
			for _, r := range refs[:4] { // killed before the last one
				errs <- q.done(ctx, r)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	left, err := vfyUnfinished(ctx, open())
	if err != nil || len(left) != 4 {
		t.Fatalf("%v %v", left, err)
	}
	for w := 0; w < 4; w++ {
		if !strings.Contains(strings.Join(left, " ")+" ", fmt.Sprintf("KST-%d4 ", w)) {
			t.Fatalf("command %d lost its last finding: %v", w, left)
		}
	}
}
