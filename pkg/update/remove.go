// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// RemoveProgram deletes the installed program, its short name kst (only when
// it points at this program) and a binary left from an earlier update. It
// returns the paths it removed.
func RemoveProgram(exe string) ([]string, error) {
	dir := filepath.Dir(exe)
	var removed []string
	for _, n := range []string{"kst", "kst.cmd"} {
		p := filepath.Join(dir, n)
		if !isOurAlias(p, filepath.Base(exe)) {
			continue
		}
		if err := os.Remove(p); err != nil {
			return removed, fmt.Errorf("remove %s: %w", p, err)
		}
		removed = append(removed, p)
	}
	CleanupOld(exe)
	if err := removeRunning(exe); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return removed, nil
		}
		return removed, fmt.Errorf("remove %s: %w", exe, err)
	}
	return append(removed, exe), nil
}

func isOurAlias(p, exeName string) bool {
	fi, err := os.Lstat(p)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		to, err := os.Readlink(p)
		return err == nil && filepath.Base(to) == exeName
	}
	if runtime.GOOS != "windows" || filepath.Ext(p) != ".cmd" || fi.Size() > 200 {
		return false
	}
	b, err := os.ReadFile(p)
	return err == nil && strings.Contains(string(b), `"%~dp0`+exeName+`"`)
}
