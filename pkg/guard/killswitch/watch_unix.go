// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows

package killswitch

import "context"

// raiseWatchPriority is a no-op off Windows. The poll already runs on its
// own OS thread.
func raiseWatchPriority() {}

// watchSignalDir is unused off Windows; Watch polls the signal file.
func watchSignalDir(ctx context.Context, signalPath string, wake chan<- struct{}) {
	<-ctx.Done()
}
