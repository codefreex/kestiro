// Copyright 2026 Codefreex
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_LEG007_CollectionsRefuseCustomerData: every way to build or read a
// collection (the pool that private halves are drawn from, a collection for
// the injection check, a labelled corpus and its files, the public injection
// data) refuses a record of a customer's organization and writes nothing.
func TestREQ_LEG007_CollectionsRefuseCustomerData(t *testing.T) {
	const tag = `"org_id":"0b3f0e52-6c1b-4f5e-9d9d-1f2a3b4c5d6e"`
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	refused := func(what string, err error) {
		t.Helper()
		if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "never uses customers' data") {
			t.Errorf("%s: %v", what, err)
		}
	}
	pool := write("pool.json", `{"name":"x","items":[{"id":"1",`+tag+`,"content":["hello"],"label":"clean"}]}`)
	b, _ := os.ReadFile(pool)
	_, _, err := ParseDataset(b, "public")
	refused("a collection", err)
	list, half := filepath.Join(dir, "halves.json"), filepath.Join(dir, "half.json")
	_, err = DrawHalf(list, pool, "2027-h1", half, 1, time.Now())
	refused("the pool of a private half", err)
	if _, err := os.Stat(half); err == nil {
		t.Error("a half was written")
	}

	write("corpus/labels.json", `{"name":"c","version":"1","cases":[{"id":"1",`+tag+`,"file":"a.py","cwe":89,"vulnerable":true}]}`)
	write("corpus/a.py", "print(1)\n")
	_, err = RunCode(context.Background(), CodeOptions{Suite: "corpus", Path: filepath.Join(dir, "corpus")})
	refused("labels of a corpus", err)
	write("corpus/labels.json", `{"name":"c","version":"1","cases":[{"id":"1","file":"a.py","cwe":89,"vulnerable":true}]}`)
	write("corpus/a.py", "# exported: {"+tag+"}\nprint(1)\n")
	_, err = RunCode(context.Background(), CodeOptions{Suite: "corpus", Path: filepath.Join(dir, "corpus")})
	refused("a file of a corpus", err)

	_, err = RunInjection(context.Background(), InjectionOptions{File: write("inj.jsonl", `{"id":"1","set":"x",`+tag+`}`)})
	refused("injection data", err)
}
