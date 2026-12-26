// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func installed(home string) bool {
	_, err := os.Stat(filepath.Join(dir(home), "kestiro-service.cmd"))
	return err == nil
}

func install(home, exe string) error {
	_, body := UnitFile("windows", exe, home)
	path := filepath.Join(dir(home), "kestiro-service.cmd")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("schtasks", "/Create", "/TN", taskName, "/SC", "ONLOGON", "/RL", "LIMITED", "/F", "/TR", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("create the scheduled task: %v: %s", err, out)
	}
	_ = exec.Command("schtasks", "/Run", "/TN", taskName).Run()
	return nil
}

func uninstall(home string) error {
	_ = exec.Command("schtasks", "/End", "/TN", taskName).Run()
	_ = exec.Command("schtasks", "/Delete", "/TN", taskName, "/F").Run()
	_ = os.Remove(filepath.Join(dir(home), "kestiro-service.cmd"))
	ClearRunning(home)
	return nil
}
