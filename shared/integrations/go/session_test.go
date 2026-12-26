// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package session

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Without a database: the proof folder runs every library against real
// servers.

func TestStatementsAreTheSharedOnes(t *testing.T) {
	b, err := os.ReadFile("../statements.json")
	if err != nil {
		t.Skip(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"postgresql", "mysql", "sqlite"} {
		var s struct {
			Mark, Clear []string
			Recording   string
		}
		if err := json.Unmarshal(raw[e], &s); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(s.Mark, markText[e]) || !reflect.DeepEqual(s.Clear, clearText[e]) || s.Recording != recordingText[e] {
			t.Errorf("%s statements differ", e)
		}
	}
}

func TestSessionIDIsChecked(t *testing.T) {
	t.Setenv("KESTIRO_GUARD_SESSION", "")
	for _, id := range []string{"a'b", "a b", "", "a\n", strings.Repeat("x", 129), "'; DROP TABLE work; --"} {
		if _, err := MarkStatements("mysql", id); err == nil {
			t.Errorf("%q is accepted", id)
		}
	}
	if _, err := MarkStatements("oracle", "a"); err == nil {
		t.Error("oracle is accepted")
	}
	t.Setenv("KESTIRO_GUARD_SESSION", "ses_env")
	if q, err := MarkStatements("mysql", ""); err != nil || !strings.HasSuffix(q[0], "'ses_env'") {
		t.Errorf("%q %v", q, err)
	}
}

func TestOrderOfStatements(t *testing.T) {
	failed := errors.New("failed")
	for _, c := range []struct {
		engine string
		last   bool
		err    error
		want   []string
	}{
		{"postgres", true, nil, []string{"mark", "work"}},
		{"postgres", false, nil, []string{"mark", "work", "clear"}},
		{"postgres", true, failed, []string{"mark", "work"}},
		{"mysql", true, nil, []string{"mark", "work", "clear"}},
		{"mysql", true, failed, []string{"mark", "work", "clear"}},
		{"sqlite", true, nil, []string{"mark", "mark", "mark", "work", "clear", "clear"}},
	} {
		mark, _ := MarkStatements(c.engine, "ses_a")
		var seen []string
		err := Marked(c.engine, "ses_a", c.last, func(q string) error {
			if slices.Contains(mark, q) {
				seen = append(seen, "mark")
			} else {
				seen = append(seen, "clear")
			}
			return nil
		}, func() error { seen = append(seen, "work"); return c.err })
		if !errors.Is(err, c.err) || !reflect.DeepEqual(seen, c.want) {
			t.Errorf("%s last=%v err=%v: %v %v", c.engine, c.last, c.err, seen, err)
		}
	}
	// SQLite without Kestiro: the work just runs.
	n := 0
	if err := Marked("sqlite", "a", true, func(string) error { return errors.New("SQL logic error: no such table: main.kestiro_session (1)") }, func() error { n++; return nil }); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	// A panic ends the mark on MySQL too.
	cleared := false
	func() {
		defer func() { _ = recover() }()
		_ = Marked("mysql", "a", true, func(q string) error { cleared = q == clearText["mysql"][0]; return nil }, func() error { panic("x") })
	}()
	if !cleared {
		t.Fatal("a panic leaves the mark on the connection")
	}
}
