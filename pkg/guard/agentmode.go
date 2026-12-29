// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// AgentModesFile is the per-agent monitor/enforce overrides in the Guard folder.
const AgentModesFile = "agent-modes.json"

type agentModesDoc struct {
	Agents map[string]string `json:"agents"`
}

// AgentModesPath is where per-agent modes are stored.
func AgentModesPath(p Paths) string {
	return filepath.Join(p.Dir, AgentModesFile)
}

// LoadAgentModes reads the per-agent modes. A missing file is an empty map.
func LoadAgentModes(p Paths) (map[string]policy.Mode, error) {
	b, err := core.ReadFile(AgentModesPath(p))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]policy.Mode{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read agent modes: %w", err)
	}
	var doc agentModesDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("read agent modes: %w", err)
	}
	out := map[string]policy.Mode{}
	for name, mode := range doc.Agents {
		name = strings.TrimSpace(name)
		switch policy.Mode(mode) {
		case policy.Monitor, policy.Enforce:
			if name != "" {
				out[name] = policy.Mode(mode)
			}
		}
	}
	return out, nil
}

// SaveAgentMode writes one agent's mode. An empty mode removes the override.
func SaveAgentMode(p Paths, agent string, mode policy.Mode) error {
	agent = strings.TrimSpace(agent)
	if agent == "" {
		return fmt.Errorf("agent name is empty")
	}
	if mode != "" && mode != policy.Monitor && mode != policy.Enforce {
		return fmt.Errorf("mode must be monitor or enforce")
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return fmt.Errorf("create guard folder: %w", err)
	}
	cur, err := LoadAgentModes(p)
	if err != nil {
		return err
	}
	if mode == "" {
		delete(cur, agent)
	} else {
		cur[agent] = mode
	}
	doc := agentModesDoc{Agents: map[string]string{}}
	for k, v := range cur {
		doc.Agents[k] = string(v)
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := AgentModesPath(p) + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("write agent modes: %w", err)
	}
	if err := core.ReplaceFile(tmp, AgentModesPath(p)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write agent modes: %w", err)
	}
	return nil
}
