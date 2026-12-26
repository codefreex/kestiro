// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package memory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// EmptyHash is the hash of an empty memory (SHA-256 of nothing).
var EmptyHash = func() string { h := sha256.Sum256(nil); return hex.EncodeToString(h[:]) }()

// hashLine is the content of an entry that affects what a fix sees. IDs,
// times and run IDs are left out, so the same knowledge always hashes the
// same way on any machine.
type hashLine struct {
	Org, Project, Repo, Finding, FP string
	Key                             Key
	RootCause, Approach, Summary    string
	Pattern                         string
	Files, Added, Deleted           int
	Test                            bool
	Outcome                         Outcome
	Gate, Model                     string
	ReuseOK, ReuseFail              int
	Retired                         bool
}

// Hash is a stable SHA-256 of the memory's content and the settings that
// change retrieval. Entries of excluded repositories are left out (they
// are never used). An empty memory hashes to EmptyHash. It also returns
// the number of entries hashed.
func (s *Store) Hash(ctx context.Context) (string, int, error) {
	list, err := s.List(ctx, Filter{IncludeRetired: true})
	if err != nil {
		return "", 0, err
	}
	ex, err := s.ExcludedRepos(ctx)
	if err != nil {
		return "", 0, err
	}
	var lines []string
	for _, e := range list {
		if _, skip := ex[e.RepoKey]; skip {
			continue
		}
		b, _ := json.Marshal(hashLine{Org: e.OrgID, Project: e.ProjectID, Repo: e.RepoKey, Finding: e.FindingRef, FP: e.FindingFingerprint,
			Key: e.Key, RootCause: e.RootCause, Approach: e.Approach, Summary: e.PatchSummary, Pattern: e.PatchPattern, Files: e.FilesChanged,
			Added: e.LinesAdded, Deleted: e.LinesDeleted, Test: e.TestPassed, Outcome: e.Outcome, Gate: e.FailedGate, Model: e.FixModel,
			ReuseOK: e.ReuseSuccess, ReuseFail: e.ReuseFailure, Retired: e.Retired()})
		lines = append(lines, string(b))
	}
	if len(lines) == 0 {
		return EmptyHash, 0, nil
	}
	sort.Strings(lines)
	st, err := s.Settings(ctx)
	if err != nil {
		return "", 0, err
	}
	sb, _ := json.Marshal(st)
	h := sha256.Sum256([]byte("kestiro-fix-memory/v1\n" + string(sb) + "\n" + strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:]), len(lines), nil
}

// Snapshot is memory frozen for a benchmark run (BEN-003).
type Snapshot struct {
	Hash          string   `json:"memory_hash"`
	Entries       int      `json:"entries"`
	ExcludedRepos []string `json:"excluded_repositories,omitempty"`
	// Store is a read-only view: retrieval works (and never returns
	// anything for excluded repositories), every write returns ErrFrozen.
	Store *Store `json:"-"`
}

// Freeze excludes the benchmark repositories (nothing is stored for them
// and lookups for them return nothing), then hashes the memory and returns
// a read-only view of it.
func (s *Store) Freeze(ctx context.Context, benchmarkRepos []string, reason string) (*Snapshot, error) {
	if reason == "" {
		reason = "benchmark repository"
	}
	for _, r := range benchmarkRepos {
		if strings.TrimSpace(r) == "" {
			continue
		}
		if err := s.ExcludeRepo(ctx, r, reason); err != nil {
			return nil, err
		}
	}
	h, n, err := s.Hash(ctx)
	if err != nil {
		return nil, err
	}
	ex, err := s.ExcludedRepos(ctx)
	if err != nil {
		return nil, err
	}
	var keys []string
	for k := range ex {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	view := *s
	view.frozen = true
	return &Snapshot{Hash: h, Entries: n, ExcludedRepos: keys, Store: &view}, nil
}
