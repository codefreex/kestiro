// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package service installs and tracks the Kestiro background worker
// (TI-001, REC-015). The worker itself is `kestiro service run`: scheduled
// jobs, advisory watch, outside checks and history clean-up. This package
// only writes the per-user start files and the status record.
package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const taskName = "Kestiro"

// Status is what `kestiro service status` prints.
type Status struct {
	Installed bool      `json:"installed"`
	Running   bool      `json:"running"`
	PID       int       `json:"pid,omitempty"`
	StartedAt time.Time `json:"started_at,omitzero"`
	Method    string    `json:"method"`
	Detail    string    `json:"detail,omitempty"`
}

type record struct {
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
}

func dir(home string) string { return filepath.Join(home, "service") }

func recordPath(home string) string { return filepath.Join(dir(home), "running.json") }

// WriteRunning records that the worker is alive.
func WriteRunning(home string) error {
	if err := os.MkdirAll(dir(home), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(record{PID: os.Getpid(), StartedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	return os.WriteFile(recordPath(home), b, 0o600)
}

// ClearRunning removes the running record.
func ClearRunning(home string) {
	_ = os.Remove(recordPath(home))
}

func readRunning(home string) (record, bool) {
	b, err := os.ReadFile(recordPath(home))
	if err != nil {
		return record{}, false
	}
	var r record
	if json.Unmarshal(b, &r) != nil || r.PID <= 0 {
		return record{}, false
	}
	return r, true
}

// Current reports whether the worker is installed and running.
func Current(home string) Status {
	st := Status{Method: methodName()}
	st.Installed = installed(home)
	if rec, ok := readRunning(home); ok && processAlive(rec.PID) {
		st.Running = true
		st.PID = rec.PID
		st.StartedAt = rec.StartedAt
	}
	switch {
	case st.Running:
		st.Detail = "The background service is running."
	case st.Installed:
		st.Detail = "The background service is installed but not running."
	default:
		st.Detail = "The background service is not installed. Run: kestiro service install"
	}
	return st
}

func methodName() string {
	switch runtime.GOOS {
	case "windows":
		return "scheduled task"
	case "darwin":
		return "launch agent"
	default:
		return "systemd user service"
	}
}

// Install writes a per-user start file and starts the worker. It does not
// need administrator rights.
func Install(home, exe string) error {
	if exe == "" {
		return fmt.Errorf("cannot find the kestiro program to start")
	}
	if err := os.MkdirAll(dir(home), 0o700); err != nil {
		return err
	}
	return install(home, exe)
}

// Uninstall stops the worker and removes the start file.
func Uninstall(home string) error {
	return uninstall(home)
}

// UnitFile is the start file contents for tests and for install.
func UnitFile(goos, exe, home string) (name, body string) {
	switch goos {
	case "windows":
		return "kestiro-service.cmd", windowsCmd(exe, home)
	case "darwin":
		return "io.kestiro.service.plist", darwinPlist(exe, home)
	default:
		return "kestiro.service", linuxUnit(exe, home)
	}
}

func windowsCmd(exe, home string) string {
	return fmt.Sprintf("@echo off\r\nset KESTIRO_HOME=%s\r\n\"%s\" service run\r\n", home, exe)
}

func linuxUnit(exe, home string) string {
	return fmt.Sprintf(`[Unit]
Description=Kestiro background service
After=default.target

[Service]
Type=simple
Environment=KESTIRO_HOME=%s
ExecStart=%s service run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, home, exe)
}

func darwinPlist(exe, home string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.kestiro.service</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>service</string>
    <string>run</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>KESTIRO_HOME</key><string>%s</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
`, exe, home)
}
