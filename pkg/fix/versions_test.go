// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRaise(t *testing.T) {
	for _, c := range []struct {
		spec, to string
		st       rangeStyle
		want     string
	}{
		{"^1.2.0", "1.4.3", npmRange, "^1.4.3"}, {"~1.2.0", "1.2.9", npmRange, "~1.2.9"}, {"1.2.0", "1.2.9", npmRange, "1.2.9"},
		{">=1.2.0 <2.0.0", "1.4.3", npmRange, ">=1.4.3 <2.0.0"}, {">= 1.2.0 < 2", "2.1.0", npmRange, "^2.1.0"}, {"^1.0.0 || ^2.0.0", "2.3.0", npmRange, "^2.3.0"},
		{"1.x", "1.4.0", npmRange, "^1.4.0"}, {"*", "1.4.0", npmRange, "*"}, {"latest", "1.4.0", npmRange, "latest"},
		{"github:a/b", "1", npmRange, "!"}, {"workspace:*", "1", npmRange, "!"}, {"npm:x@1", "1", npmRange, "!"},
		{"~1.2", "1.4.3", composerRange, "^1.4.3"}, {"^1.2|^2.0", "2.0.4", composerRange, "^2.0.4"}, {"1.2.3", "1.2.4", composerRange, "1.2.4"}, {"dev-main", "1", composerRange, "!"},
		{"1.2", "1.4.3", cargoRange, "1.4.3"}, {"=1.2.0", "1.4.3", cargoRange, "=1.4.3"}, {">=1.2, <1.9", "1.4.3", cargoRange, ">=1.4.3,<1.9"},
		{"^3.1", "3.1.4", poetryRange, "^3.1.4"},
		{"==2.0", "2.0.1", pythonRange, "==2.0.1"}, {"~=2.0", "2.3.1", pythonRange, "~=2.3,>=2.3.1"}, {">=2,<3", "2.3.1", pythonRange, ">=2.3.1,<3"}, {"==2.*", "2.3.1", pythonRange, "~=2.3.1"},
		{"~> 1.2", "1.4.3", rubyRange, "~> 1.4,>= 1.4.3"}, {"~> 1.2.3", "1.2.9", rubyRange, "~> 1.2.9"}, {">= 1.2", "1.4", rubyRange, ">= 1.4"}, {"1.2.3", "1.2.4", rubyRange, "1.2.4"},
	} {
		got, ok := raised(c.spec, c.to, c.st)
		if !ok {
			got = "!"
		}
		if got != c.want {
			t.Errorf("%q to %s: got %q, want %q", c.spec, c.to, got, c.want)
		}
	}
}

func TestInsertJSON(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"no object yet", "{\n    \"name\": \"x\"\n}\n", "{\n    \"pnpm\": {\n        \"overrides\": {\n            \"a@<2\": \"1\"\n        }\n    },\n    \"name\": \"x\"\n}\n"},
		{"half there", "{\n  \"pnpm\": {}\n}", "{\n  \"pnpm\": {\n    \"overrides\": {\n      \"a@<2\": \"1\"\n    }\n  }\n}"},
		{"all there", "{\n  \"n\": [1, {\"pnpm\": 2}],\n  \"pnpm\": {\n    \"overrides\": {\n      \"b\": \"2\"\n    }\n  }\n}", "{\n  \"n\": [1, {\"pnpm\": 2}],\n  \"pnpm\": {\n    \"overrides\": {\n      \"a@<2\": \"1\",\n      \"b\": \"2\"\n    }\n  }\n}"},
		{"not an object", `{"pnpm": 3}`, ""},
		{"no JSON", `[`, ""},
	} {
		got, ok := insertJSON(c.text, []string{"pnpm", "overrides"}, "a@<2", "1")
		if ok != (c.want != "") || got != c.want {
			t.Errorf("%s: got %v\n%s\nwant\n%s", c.name, ok, got, c.want)
		}
		if ok && !json.Valid([]byte(got)) {
			t.Errorf("%s: not valid JSON", c.name)
		}
	}
	if got, _ := insertJSON("{\r\n  \"a\": 1\r\n}", []string{"o"}, "k", "v"); strings.Count(got, "\r\n") != strings.Count(got, "\n") {
		t.Errorf("mixed line ends: %q", got)
	}
}
