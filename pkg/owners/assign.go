// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package owners

import (
	"context"
	"fmt"
	"strings"
)

// Choice is who looks after a file, and why.
type Choice struct {
	Name   string `json:"name"`
	Source string `json:"source"` // codeowners or history
	Why    string `json:"why"`
}

// Of picks an owner for a path: the CODEOWNERS file first, then the person
// who wrote most of the given lines in Git. It returns nil when neither
// names anyone. A CODEOWNERS line is data: it can name an owner, nothing else.
func Of(ctx context.Context, root, file string, from, to int) *Choice {
	file = strings.TrimPrefix(strings.ReplaceAll(file, "\\", "/"), "./")
	if root == "" || file == "" {
		return nil
	}
	if f, err := Load(root); err == nil && f != nil {
		if m, ok := f.OwnersOf(file); ok && len(m.Owners) > 0 {
			name := strings.Join(m.Owners, ", ")
			why := fmt.Sprintf("%s names %s for %s", f.Path, name, file)
			if m.Pattern != "" {
				why = fmt.Sprintf("%s line %d (%s) names %s", f.Path, m.Line, m.Pattern, name)
			}
			return &Choice{Name: name, Source: "codeowners", Why: why}
		}
	}
	if a := Wrote(ctx, root, file, from, to); a != nil {
		name := a.Name
		if name == "" {
			name = a.Email
		}
		if name == "" {
			return nil
		}
		why := fmt.Sprintf("Git history: %s wrote most of these lines", name)
		if a.Email != "" && a.Name != "" {
			why = fmt.Sprintf("Git history: %s <%s> wrote most of these lines", a.Name, a.Email)
		}
		return &Choice{Name: name, Source: "history", Why: why}
	}
	return nil
}
