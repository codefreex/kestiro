// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// SensorUnitName is the systemd service name.
const SensorUnitName = "kestiro-sensor.service"

// SensorUnitDir is where the service file belongs.
const SensorUnitDir = "/etc/systemd/system"

// unitQuote writes a value for a systemd unit file, where spaces, quotes,
// percent signs and (in commands) dollar signs have a meaning.
func unitQuote(s string, command bool) string {
	s = strings.ReplaceAll(s, "%", "%%")
	if command {
		s = strings.ReplaceAll(s, "$", "$$")
	}
	if !strings.ContainsAny(s, " \t\"\\'") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// SensorUnit is the systemd unit that runs the sensor. home is the Kestiro
// folder with its settings and alerts: a system service has no home folder of
// its own, and the unit lets the program write nowhere else.
func SensorUnit(exe, home string) string {
	return fmt.Sprintf(`[Unit]
Description=Kestiro host sensor (runtime monitoring)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=%s
ExecStart=%s runtime sensor run
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectHome=read-only
ProtectSystem=full
ReadWritePaths=%s
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`, unitQuote("KESTIRO_HOME="+home, false), unitQuote(exe, true), unitQuote(home, false))
}

// InstallSensorUnit writes the unit file into dir (normally SensorUnitDir)
// and returns its path.
func InstallSensorUnit(dir, exe, home string) (string, error) {
	if !filepath.IsAbs(exe) {
		return "", errors.New("the kestiro program path must be absolute")
	}
	if !filepath.IsAbs(home) {
		return "", errors.New("the path of the Kestiro folder must be absolute")
	}
	if strings.ContainsAny(exe+home, "\r\n\x00") {
		return "", errors.New("a path with a line break cannot be used in a service")
	}
	p := filepath.Join(dir, SensorUnitName)
	// Everybody may read it, as every unit file: it says which folder holds
	// the settings, and holds nothing secret.
	if err := os.WriteFile(p, []byte(SensorUnit(exe, home)), 0o644); err != nil { //nolint:gosec
		return "", fmt.Errorf("write %s: %w", p, err)
	}
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec
		return "", fmt.Errorf("write %s: %w", p, err)
	}
	return p, nil
}

var reUnitHome = regexp.MustCompile(`(?m)^Environment=("?)KESTIRO_HOME=(.*?)"?\s*$`)

// SensorServiceHome returns the Kestiro folder that the installed sensor
// service uses, or "" when no service is installed.
func SensorServiceHome(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, SensorUnitName))
	if err != nil {
		return ""
	}
	m := reUnitHome.FindStringSubmatch(string(b))
	if m == nil {
		return ""
	}
	home := m[2]
	if m[1] != "" {
		home = strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(home)
	}
	return strings.ReplaceAll(home, "%%", "%")
}
