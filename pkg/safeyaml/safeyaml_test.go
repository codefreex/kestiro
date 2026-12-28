// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package safeyaml

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func distinct(n int, indent string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%sk%d: 1\n", indent, i)
	}
	return b.String()
}

func TestHostileFilesEndAtOnce(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want error
	}{
		"one key repeated":             {"x:\n" + strings.Repeat("  a:\n", 10_000), ErrRepeated},
		"repeated in a later mapping":  {"x: 1\ny:\n  z:\n" + strings.Repeat("    a:\n", 200), ErrRepeated},
		"too many different keys":      {distinct(60_000, ""), ErrKeys},
		"a large part used many times": {"a: &a\n" + distinct(5_000, "  ") + "b: [" + strings.Repeat("*a,", 200) + "]\n", ErrKeys},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			var v any
			if err := Unmarshal([]byte(c.text), &v); !errors.Is(err, c.want) {
				t.Errorf("Unmarshal: %.200v, want %v", err, c.want)
			}
			if err := Check([]byte("ok: 1\n---\n" + c.text)); !errors.Is(err, c.want) {
				t.Errorf("Check: %.200v, want %v", err, c.want)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("it took %s", d)
			}
		})
	}
}

func TestOrdinaryFilesReadAsBefore(t *testing.T) {
	for _, text := range []string{
		"", "# nothing\n", "a: 1\nb: [x, y]\nc: {d: e}\n", "a: &a {x: 1}\nb: *a\nc:\n  <<: *a\n  y: 2\n",
		"a: 1\na: 2\n", "a: [\n", "a: &a [*a]\n", "- 1\n- true\n- ~\n", "1: x\ntrue: y\n", distinct(3_000, ""),
	} {
		var got, want any
		err, wantErr := Unmarshal([]byte(text), &got), yaml.Unmarshal([]byte(text), &want)
		if fmt.Sprint(err) != fmt.Sprint(wantErr) || !reflect.DeepEqual(got, want) {
			t.Errorf("%.40q gives %.80v, %v; the library gives %.80v, %v", text, got, err, want, wantErr)
		}
		if err := Check([]byte(text)); err != nil {
			t.Errorf("Check(%.40q): %v", text, err)
		}
	}
}
