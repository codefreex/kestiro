// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package toolchain

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/store"
)

// ConfigFile is where saved tool paths live, under the Kestiro folder.
const ConfigFile = "tools.json"

// Config holds the install paths saved with `kestiro tools setup`.
type Config struct {
	Paths map[string]string `json:"paths"`
	path  string
}

// LoadConfig reads the saved paths (an empty config when there is none).
// home "" means the Kestiro folder (store.Home).
func LoadConfig(home string) (*Config, error) {
	if home == "" {
		h, err := store.Home()
		if err != nil {
			return &Config{Paths: map[string]string{}}, err
		}
		home = h
	}
	c := &Config{Paths: map[string]string{}, path: filepath.Join(home, ConfigFile)}
	b, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("read %s: %w", c.path, err)
	}
	if err := json.Unmarshal(b, c); err != nil {
		return &Config{Paths: map[string]string{}, path: c.path}, fmt.Errorf("the saved tool paths in %s are damaged: %w", c.path, err)
	}
	if c.Paths == nil {
		c.Paths = map[string]string{}
	}
	return c, nil
}

// SetPath saves the install path of a tool after checking it exists and
// holds the tool. An empty path forgets the saved one.
func (c *Config) SetPath(id, p string) error {
	t, ok := Lookup(id)
	if !ok {
		return fmt.Errorf("unknown tool %q (known: %s)", id, strings.Join(IDs(), ", "))
	}
	if strings.TrimSpace(p) == "" {
		delete(c.Paths, id)
		return c.save()
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", p, err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return fmt.Errorf("%s does not exist", abs)
	}
	if fi.IsDir() && len(t.HomeRel) == 0 {
		return fmt.Errorf("%s is a folder; give the path of the %s program itself", abs, t.Name)
	}
	if fi.IsDir() {
		env := Env{Config: &Config{Paths: map[string]string{id: abs}}}
		if found, _ := locate(env.fill(), t); found == "" {
			return fmt.Errorf("%s does not look like a %s folder (expected %s inside it)", abs, t.Name, strings.Join(t.HomeRel, " or "))
		}
	}
	c.Paths[id] = abs
	return c.save()
}

func (c *Config) save() error {
	if c.path == "" {
		return errors.New("no place to save tool paths")
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	keys := make([]string, 0, len(c.Paths))
	for k := range c.Paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(c.path, b, 0o600)
}
