// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// registryRoot is HKEY_LOCAL_MACHINE. Tests use a scratch folder of the
// current user instead.
var registryRoot = registry.LOCAL_MACHINE

const registryView = registry.WOW64_64KEY

// ReadReg reads a number below HKEY_LOCAL_MACHINE.
func (OSSystem) ReadReg(path, name string) (value uint32, exists bool, missing int, err error) {
	k, err := registry.OpenKey(registryRoot, path, registry.QUERY_VALUE|registryView)
	if errors.Is(err, fs.ErrNotExist) {
		parts := strings.Split(path, `\`)
		for n := len(parts) - 1; n >= 0; n-- {
			missing++
			if n == 0 {
				break
			}
			if p, err := registry.OpenKey(registryRoot, strings.Join(parts[:n], `\`), registry.QUERY_VALUE|registryView); err == nil {
				p.Close()
				break
			}
		}
		return 0, false, missing, nil
	}
	if err != nil {
		return 0, false, 0, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return 0, false, 0, nil
	case errors.Is(err, registry.ErrUnexpectedType):
		return 0, false, 0, fmt.Errorf("%s is not a number", name)
	case err != nil:
		return 0, false, 0, err
	case v > 1<<32-1:
		return 0, false, 0, fmt.Errorf("%s is larger than Kestiro can restore", name)
	}
	return uint32(v), true, 0, nil
}

// WriteReg sets a number below HKEY_LOCAL_MACHINE.
func (OSSystem) WriteReg(path, name string, value uint32) error {
	k, _, err := registry.CreateKey(registryRoot, path, registry.SET_VALUE|registryView)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, value)
}

// DeleteReg removes a value and the folders that were made for it.
func (OSSystem) DeleteReg(path, name string, folders int) error {
	k, err := registry.OpenKey(registryRoot, path, registry.SET_VALUE|registryView)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	err = k.DeleteValue(name)
	k.Close()
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	for ; folders > 0; folders-- {
		k, err := registry.OpenKey(registryRoot, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registryView)
		if err != nil {
			return nil //nolint:nilerr // an empty folder left behind changes nothing
		}
		st, err := k.Stat()
		k.Close()
		if err != nil || st.SubKeyCount+st.ValueCount > 0 {
			return nil //nolint:nilerr // someone else uses the folder by now
		}
		if registry.DeleteKey(registryRoot, path) != nil {
			return nil
		}
		i := strings.LastIndex(path, `\`)
		if i < 0 {
			return nil
		}
		path = path[:i]
	}
	return nil
}
