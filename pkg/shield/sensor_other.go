// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !linux

package shield

import (
	"context"
	"runtime"
)

// CheckSensor reports that the host sensor needs Linux.
func CheckSensor() SensorStatus {
	return SensorStatus{OS: runtime.GOOS, Supported: false,
		Missing: []string{"Linux"},
		Message: "The host sensor runs on Linux servers and Kubernetes nodes only. On " + osName() +
			", watch web traffic with kestiro runtime proxy or read server logs with kestiro runtime logs."}
}

// RunSensor is not available on this operating system.
func RunSensor(ctx context.Context, sink func(HostEvent)) error {
	return ErrSensorUnsupported
}

func osName() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	}
	return runtime.GOOS
}

func stopProcess(HostEvent) error { return ErrSensorUnsupported }

func sensorLoad() func() float64 { return func() float64 { return 0 } }
