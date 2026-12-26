// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import "github.com/spf13/pflag"

// isolationFlag adds --isolation. Its old name, --sandbox, still works and is
// not shown.
func isolationFlag(f *pflag.FlagSet, p *string, def, usage string) {
	f.StringVar(p, "isolation", def, usage)
	f.StringVar(p, "sandbox", def, usage)
	_ = f.MarkHidden("sandbox")
}

// isolationGiven says that the person chose an isolation.
func isolationGiven(f *pflag.FlagSet) bool { return f.Changed("isolation") || f.Changed("sandbox") }
