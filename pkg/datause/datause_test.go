// Copyright 2026 Codefreex
// SPDX-License-Identifier: Apache-2.0

package datause

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefuse(t *testing.T) {
	const org = "0b3f0e52-6c1b-4f5e-9d9d-1f2a3b4c5d6e"
	for name, data := range map[string]string{
		"a finding of an export": `{"id":"x","org_id":"` + org + `","title":"SQL injection"}`,
		"a copy with other case": "id: x\norganization_id: '" + strings.ToUpper(org) + "'\n",
		"the export's list":      `{"format": "kestiro.org-export.v2", "files": []}`,
		"encrypted content":      "a\x02kst1:3:p:AAAA",
		"encrypted, in JSON":     `{"title":"\u0002kst1:3:p:AAAA"}`,
	} {
		err := Refuse("pool.json", []byte("[\n"+data))
		if err == nil || !strings.Contains(err.Error(), "pool.json") || !strings.Contains(err.Error(), "never uses customers' data") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, data := range map[string]string{
		"a public collection": `{"items":[{"id":"1","content":"your org_id is missing"}]}`,
		"code about orgs":     `func f(org_id string) { q("SELECT 1 WHERE org_id = $1") }`,
		"an example id":       `{"org_id":"acme"}`,
	} {
		if err := Refuse("x", []byte(data)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := filepath.Join(t.TempDir(), "pool.json")
	if err := os.WriteFile(p, []byte(`{"org_id":"`+org+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if RefuseFile(p) == nil {
		t.Error("a file was taken")
	}
	if RefuseFile(p+".none") == nil {
		t.Error("a missing file was taken")
	}
}
