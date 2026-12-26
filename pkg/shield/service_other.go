// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !linux

package shield

// OnlyRootChanges is for the sensor service, which needs Linux.
func OnlyRootChanges(string) error { return ErrSensorUnsupported }
