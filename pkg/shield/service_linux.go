// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"fmt"
	"os"
	"path/filepath"
)

// OnlyRootChanges reports an error unless only root can change the program
// at path. A service that runs as root must not start a file that another
// user can replace.
func OnlyRootChanges(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for p := real; ; p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if !ownedByRoot(st) {
			return fmt.Errorf("others than root can change %s", p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
