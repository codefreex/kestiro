// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Preview returns the findings that Ingest would store for the project in
// root, with the numbers, accepted risks and other decisions they would have.
// Nothing is saved. There is one for each input, nil where Ingest would skip
// it. open holds the text of files that are not saved yet, by
// their path in the project.
func (s *Store) Preview(ctx context.Context, root string, open map[string]string, inputs []Input) ([]*Finding, error) {
	root, err := cleanRoot(root)
	if err != nil {
		return nil, err
	}
	res := &IngestResult{}
	src := &sourceLines{root: root, files: map[string][]string{}}
	for name, text := range open {
		sc := bufio.NewScanner(strings.NewReader(text)) // as readLines does
		sc.Buffer(nil, 1<<20)
		lines := []string{}
		for len(text) <= maxSourceBytes && sc.Scan() {
			lines = append(lines, sc.Text())
		}
		src.files[NormalizePath(root, name)] = lines
	}
	proj, err := s.ProjectByRoot(ctx, root)
	if err != nil && !IsNotFound(err) {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	now := s.now()
	if proj == nil {
		proj = &Project{ID: core.NewID("prj")}
		if _, err := tx.ExecContext(ctx, `INSERT INTO projects(id,name,root,created_at) VALUES(?,?,?,?)`, proj.ID, "preview", root, ts(now)); err != nil {
			return nil, fmt.Errorf("look at the project: %w", err)
		}
	}
	out := make([]*Finding, len(inputs))
	preps := make([]*prepared, len(inputs))
	for i, in := range inputs {
		if p, ok := s.prepare(root, src, in, res); ok {
			preps[i] = p
		}
	}
	own := newBatch(preps)
	for i, p := range preps {
		if p == nil {
			continue
		}
		id, err := s.ingestOne(ctx, tx, proj.ID, "", SystemActor, IngestOptions{}, own, p, now, res)
		if err != nil {
			return nil, err
		}
		f, err := s.get(ctx, tx, proj.ID, id)
		if err != nil {
			return nil, err
		}
		if f.Status == core.StatusAccepted && f.Acceptance != nil && !f.Acceptance.ExpiresAt.After(now) {
			f.Status = core.StatusOpen
		}
		out[i] = f
	}
	return out, nil
}
