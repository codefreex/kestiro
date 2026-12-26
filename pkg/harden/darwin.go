// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

const socketFilterFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func darwinChecks(ctx context.Context, sys System) []Check {
	cs := append([]Check{macFileVault(ctx, sys), macFirewall(ctx, sys), macGatekeeper(ctx, sys)}, darwinMoreChecks(ctx, sys)...)
	for i := range cs {
		cs[i].Area = macAreas[cs[i].ID]
	}
	refer(cs, benchMac, 0)
	return cs
}

func macFileVault(ctx context.Context, sys System) Check {
	c := Check{
		ID: "macos.filevault", Title: "FileVault disk encryption is on", Severity: core.SevMedium,
		Expected: "FileVault is On",
		Fix:      "Open System Settings > Privacy & Security > FileVault and turn it on.",
	}
	out, err := sys.Run(ctx, "fdesetup", "status")
	if err != nil && out == "" {
		c.Status, c.Detail = StatusUnknown, "Could not read FileVault status."
		return c
	}
	line := firstLine(strings.TrimSpace(out))
	c.Current = line
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "filevault is on"):
		c.Status = StatusPass
	case strings.Contains(low, "encryption in progress"):
		c.Status, c.Detail = StatusPass, "Encryption is in progress."
	case strings.Contains(low, "filevault is off"):
		c.Status, c.Detail = StatusFail, "The disk is not encrypted; anyone with the machine can read it."
	default:
		c.Status = StatusUnknown
	}
	return c
}

func macFirewall(ctx context.Context, sys System) Check {
	c := Check{
		ID: "macos.firewall", Title: "The macOS firewall is on", Severity: core.SevMedium,
		Expected: "Firewall enabled",
		Fix:      "Open System Settings > Network > Firewall and turn it on.",
	}
	out, err := sys.Run(ctx, socketFilterFW, "--getglobalstate")
	if err != nil && out == "" {
		c.Status, c.Detail = StatusUnknown, "Could not read the firewall state."
		return c
	}
	c.Current = firstLine(strings.TrimSpace(out))
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "disabled") || strings.Contains(low, "state = 0"):
		c.Status, c.AutoFix, c.Detail = StatusFail, true, "Incoming connections to apps are not filtered."
	case strings.Contains(low, "enabled") || strings.Contains(low, "state = 1") || strings.Contains(low, "state = 2"):
		c.Status = StatusPass
	default:
		c.Status = StatusUnknown
	}
	return c
}

func macGatekeeper(ctx context.Context, sys System) Check {
	c := Check{
		ID: "macos.gatekeeper", Title: "Gatekeeper checks apps before they open", Severity: core.SevHigh,
		Expected: "assessments enabled",
		Fix:      "Run: sudo spctl --master-enable, then check System Settings > Privacy & Security allows apps from the App Store and identified developers.",
	}
	out, err := sys.Run(ctx, "spctl", "--status")
	if err != nil && out == "" {
		c.Status, c.Detail = StatusUnknown, "Could not read Gatekeeper status."
		return c
	}
	c.Current = firstLine(strings.TrimSpace(out))
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "assessments enabled"):
		c.Status = StatusPass
	case strings.Contains(low, "assessments disabled"):
		c.Status, c.AutoFix, c.Detail = StatusFail, true, "Any downloaded app can run without a signature check."
	default:
		c.Status = StatusUnknown
	}
	return c
}
