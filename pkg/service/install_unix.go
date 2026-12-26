// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func installed(home string) bool {
	_, err := os.Stat(unitPath(home))
	return err == nil
}

func unitPath(home string) string {
	if runtime.GOOS == "darwin" {
		h, _ := os.UserHomeDir()
		return filepath.Join(h, "Library", "LaunchAgents", "io.kestiro.service.plist")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".config", "systemd", "user", "kestiro.service")
}

func install(home, exe string) error {
	name, body := UnitFile(runtime.GOOS, exe, home)
	_ = name
	path := unitPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		_ = exec.Command("launchctl", "unload", path).Run()
		if out, err := exec.Command("launchctl", "load", path).CombinedOutput(); err != nil {
			return fmt.Errorf("start the launch agent: %v: %s", err, out)
		}
		return nil
	}
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	if out, err := exec.Command("systemctl", "--user", "enable", "--now", "kestiro.service").CombinedOutput(); err != nil {
		return fmt.Errorf("start the user service: %v: %s (you can still run: kestiro service run)", err, out)
	}
	return nil
}

func uninstall(home string) error {
	path := unitPath(home)
	if runtime.GOOS == "darwin" {
		_ = exec.Command("launchctl", "unload", path).Run()
	} else {
		_ = exec.Command("systemctl", "--user", "disable", "--now", "kestiro.service").Run()
	}
	_ = os.Remove(path)
	ClearRunning(home)
	return nil
}
