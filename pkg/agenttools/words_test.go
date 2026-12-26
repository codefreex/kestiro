// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agenttools

import (
	"regexp"
	"testing"
)

// screenWords are technical words that must not reach the screen: a tool's
// verb and description show on action cards and in the tool list.
var screenWords = regexp.MustCompile(`(?i)\bsandbox(es)?\b|\bmicrovms?\b|\btool calls?\b`)

func TestBuiltinToolWordsArePlain(t *testing.T) {
	for _, tool := range []Tool{codeSearch{}, readFile{}, findingsQuery{}, findingShow{}, scanTool{}, verifyTool{}, fixTool{}} {
		sp := tool.Spec()
		for _, s := range []string{sp.Verb, sp.Description} {
			if screenWords.MatchString(s) {
				t.Errorf("%s: %q uses a technical word", sp.Name, s)
			}
		}
	}
}
