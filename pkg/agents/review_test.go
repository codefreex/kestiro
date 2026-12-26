// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agents

import "testing"

// Regression: a hook installed from the short program name (kst) was not
// recognised, so installing again added a second hook and uninstall left it.
func TestIsKestiroHook(t *testing.T) {
	cases := []struct {
		cmd  string
		want bool
	}{
		{`"C:/Program Files/Kestiro/kestiro.exe" guard hook --agent cursor`, true},
		{`"/usr/local/bin/kst" guard hook --agent claude-code`, true},
		{`"C:/tools/kst.exe" guard hook --agent gemini-cli`, true},
		{`kst guard hook --agent windsurf`, true},
		{`/opt/kestiro/bin/kestiro guard hooks status`, false},
		{`./mine.sh guard hook --agent cursor`, false},
		{`/usr/bin/makst guard hook --agent cursor`, false},
	}
	for _, c := range cases {
		if got := IsKestiroHook(c.cmd); got != c.want {
			t.Errorf("%q: got %v", c.cmd, got)
		}
	}
}
