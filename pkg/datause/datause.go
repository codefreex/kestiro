// Copyright 2026 Codefreex
// SPDX-License-Identifier: Apache-2.0

// Package datause keeps customers' data out of everything that would make
// Kestiro better for somebody else: test collections, training data and
// research. Kestiro promises that in its terms, and this is where the promise
// is kept: what Kestiro Cloud hands out names the organization it belongs to
// in every record, and every program that builds or reads a collection asks
// here first.
package datause

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/codefreex/kestiro/pkg/core"
)

var marks = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a record that belongs to an organization in Kestiro Cloud",
		regexp.MustCompile(`(?i)["']?\b(?:org_id|organization_id)\b["']?\s*[:=]\s*["'][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}["']`)},
	{"the list of contents of an organization's export", regexp.MustCompile(`"format"\s*:\s*"kestiro\.org-export\.`)},
	{"content that is encrypted for an organization", regexp.MustCompile(`\\u0002kst1:|\x02kst1:`)},
}

// Refuse returns an error when data came from a customer's organization.
// name says in the error which input it was.
func Refuse(name string, data []byte) error {
	for _, m := range marks {
		if at := m.re.FindIndex(data); at != nil {
			return core.Refused("%s holds %s (line %d). Kestiro never uses customers' data for tests, training or research, not even anonymized",
				name, m.what, 1+bytes.Count(data[:at[0]], []byte("\n")))
		}
	}
	return nil
}

// RefuseFile is Refuse for a file.
func RefuseFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256<<20))
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return Refuse(path, b)
}
