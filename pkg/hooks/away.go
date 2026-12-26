// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

// SetAway says what a hook does when Guard itself cannot decide. Without
// blockAll it refuses what deletes, sends or pushes something; with it, it
// refuses every action of the agent.
func (m *Manager) SetAway(blockAll bool) (*State, error) {
	st, err := LoadState(m.Dir)
	if err != nil || st.AwayBlockAll == blockAll {
		return st, err
	}
	st.AwayBlockAll = blockAll
	detail := "refuse what deletes, sends or pushes"
	if blockAll {
		detail = "refuse everything"
	}
	st.audit(m.now(), m.Actor, "when_away", detail)
	return st, SaveState(m.Dir, st)
}

// refusesAll reports whether a person chose to refuse everything while Guard
// cannot decide.
func (r *Runner) refusesAll() bool {
	st, err := LoadState(r.Dir)
	return err == nil && st.AwayBlockAll
}
