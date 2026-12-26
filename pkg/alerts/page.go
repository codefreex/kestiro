// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package alerts

import (
	"context"
	"strings"
)

// Page is the address of a console page that an alert can link to, or empty
// while no console can be opened. Full addresses stay as they are.
func (h *Hub) Page(ctx context.Context, path string) string {
	if !strings.HasPrefix(path, "/") {
		return path
	}
	return h.page(ctx, path)
}
