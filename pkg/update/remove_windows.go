// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// removeRunning deletes the program. Windows cannot delete a program that is
// running, so it is renamed first and a short background command deletes the
// renamed file after this process has ended.
func removeRunning(exe string) error {
	err := os.Remove(exe)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return err
	}
	name := fmt.Sprintf("kestiro-removed-%d.exe", os.Getpid())
	moved := filepath.Join(filepath.Dir(exe), name)
	if err := os.Rename(exe, moved); err != nil {
		return err
	}
	// The deleter must not keep the install folder as its working folder:
	// Windows will not remove that folder while cmd.exe still sits in it.
	if strings.ContainsAny(moved, "\"&|<>") {
		return fmt.Errorf("%s was renamed to %s and has to be deleted by hand", exe, moved)
	}
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	cmd.Dir = os.Getenv("SystemRoot")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       `cmd.exe /d /c "for /l %i in (1,1,30) do @if exist "` + moved + `" (del /f /q "` + moved + `" 2>nul & ping -n 2 127.0.0.1 >nul)"`,
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%s was renamed to %s and has to be deleted by hand: %w", exe, name, err)
	}
	return cmd.Process.Release()
}

// userEnvKey is the registry key of the user's environment (replaced in tests).
var userEnvKey = "Environment"

// RemoveFromUserPath takes dir out of the user PATH, the way install.ps1 put
// it in: entries with variables such as %USERPROFILE% stay as they are.
func RemoveFromUserPath(dir string) (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, userEnvKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer k.Close()
	old, typ, err := k.GetStringValue("Path")
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	want := strings.TrimRight(dir, `\`)
	var keep []string
	found := false
	for _, p := range strings.Split(old, ";") {
		full, err := registry.ExpandString(p)
		if err != nil {
			full = p
		}
		if p != "" && (strings.EqualFold(strings.TrimRight(p, `\`), want) || strings.EqualFold(strings.TrimRight(full, `\`), want)) {
			found = true
			continue
		}
		keep = append(keep, p)
	}
	if !found {
		return false, nil
	}
	now := strings.Join(keep, ";")
	if typ == registry.EXPAND_SZ {
		err = k.SetExpandStringValue("Path", now)
	} else {
		err = k.SetStringValue("Path", now)
	}
	return err == nil, err
}
