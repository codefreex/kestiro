// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"fmt"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/owners"
)

func init() {
	AfterIngest(assignNew)
}

// assignNew gives each new finding an owner from CODEOWNERS or Git history,
// unless a person already chose one.
func assignNew(ctx context.Context, s *Store, projectID string, created []string) error {
	p, err := s.Project(ctx, projectID)
	if err != nil {
		return err
	}
	return RouteOwners(ctx, s, p, created)
}

// RouteOwners sets the worked-out owner of the given findings (or of every
// open finding when uids is empty). A person who already chose stays.
func RouteOwners(ctx context.Context, s *Store, p *Project, uids []string) error {
	if p == nil || p.Root == "" {
		return nil
	}
	var list []Finding
	if len(uids) == 0 {
		var err error
		list, err = s.List(ctx, Filter{ProjectID: p.ID, Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}})
		if err != nil {
			return err
		}
	} else {
		for _, uid := range uids {
			f, err := s.Get(ctx, p.ID, uid)
			if err != nil {
				continue
			}
			list = append(list, *f)
		}
	}
	var first error
	for i := range list {
		f := &list[i]
		if f.OwnerSource == OwnerPerson {
			continue
		}
		c := owners.Of(ctx, p.Root, f.Location.File, f.Location.StartLine, f.Location.EndLine)
		if c == nil {
			continue
		}
		src := OwnerFile
		if c.Source == "history" {
			src = OwnerHistory
		}
		if _, err := s.SetOwner(ctx, f.UID, c.Name, src, c.Why); err != nil && first == nil {
			first = fmt.Errorf("owner of %s: %w", f.ID, err)
		}
	}
	return first
}
