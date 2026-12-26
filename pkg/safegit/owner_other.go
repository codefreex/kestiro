// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !unix

package safegit

import "context"

// giveBack is only needed where root works in the folders of other people.
func giveBack(context.Context, string) func() { return func() {} }
