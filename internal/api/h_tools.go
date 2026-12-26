// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"net/http"

	"github.com/codefreex/kestiro/pkg/toolchain"
)

func toExternalTool(s toolchain.Status) ExternalTool {
	return ExternalTool{ID: s.ID, Name: s.Name, Purpose: string(s.Purpose), Licence: s.Licence, Found: s.Found, Version: s.Version, Path: s.Path,
		RunsAs: s.RunsAs, InstallHint: s.InstallHint, Uses: s.Uses, MinVersion: s.MinVersion, TooOld: s.TooOld, UserInstalledOnly: s.Copyleft, Note: s.Note}
}

// detect looks for the tools again and keeps the answer.
func (es *engineState) detect(r *http.Request) *ToolList {
	sts := toolchain.Detect(r.Context(), engineToolEnv(), nil)
	out := &ToolList{Items: make([]ExternalTool, 0, len(sts)), CheckedAt: es.s.now().UTC()}
	for _, st := range sts {
		out.Items = append(out.Items, toExternalTool(st))
	}
	es.mu.Lock()
	es.tools = out
	es.mu.Unlock()
	return out
}

func (es *engineState) hListTools(w http.ResponseWriter, r *http.Request) {
	es.mu.Lock()
	t := es.tools
	es.mu.Unlock()
	if t == nil {
		t = es.detect(r)
	}
	writeJSON(w, http.StatusOK, t)
}

func (es *engineState) hDetectTools(w http.ResponseWriter, r *http.Request) {
	t := es.detect(r)
	es.s.audit(r, "tools.detect", "Looked for external tools again", nil)
	writeJSON(w, http.StatusOK, t)
}
