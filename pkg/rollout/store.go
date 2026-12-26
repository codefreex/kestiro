// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// Store keeps the records of rollouts in a folder, one file each.
type Store struct{ Dir string }

var idText = regexp.MustCompile(`^rol_[A-Za-z0-9]{6,40}$`)

// ErrNotFound means that there is no such rollout.
var ErrNotFound = errors.New("there is no such rollout")

// Save writes a record so that a crash leaves the old or the new one.
func (s Store) Save(r Record) error {
	if !idText.MatchString(r.ID) {
		return errors.New("the rollout has no valid id")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(s.Dir, r.ID+".json")
	if err := os.WriteFile(p+".new", b, 0o600); err != nil {
		return err
	}
	return moveOver(p+".new", p)
}

// moveOver replaces p with tmp. Windows refuses that while another program
// reads p, so it is tried again for a moment.
func moveOver(tmp, p string) error {
	for i := 0; ; i++ {
		err := os.Rename(tmp, p)
		if err == nil || i == 60 || !errors.Is(err, fs.ErrPermission) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Get reads one record; an empty id means the newest.
func (s Store) Get(id string) (Record, error) {
	if id == "" {
		all, err := s.List()
		if err != nil {
			return Record{}, err
		}
		if len(all) == 0 {
			return Record{}, ErrNotFound
		}
		return all[0], nil
	}
	if !idText.MatchString(id) {
		return Record{}, ErrNotFound
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, id+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, err
	}
	var r Record
	return r, json.Unmarshal(b, &r)
}

// List gives all records, newest first.
func (s Store) List() ([]Record, error) {
	files, err := filepath.Glob(filepath.Join(s.Dir, "rol_*.json"))
	if err != nil {
		return nil, err
	}
	out := []Record{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var r Record
		if json.Unmarshal(b, &r) == nil && r.ID != "" {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Record) int { return b.Started.Compare(a.Started) })
	return out, nil
}
