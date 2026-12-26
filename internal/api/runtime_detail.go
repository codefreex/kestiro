// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "github.com/codefreex/kestiro/pkg/shield"

// addRuntimeDetail adds which program, which credential and which call was
// behind a runtime event (MON-007). Names come from the engine, which masks
// accounts and never stores a credential itself.
func addRuntimeDetail(ev *RuntimeEvent, e shield.Event) {
	if e.ActorKind == shield.ActorService {
		ev.ActorKind = "system" // a program: neither a person nor an agent
	}
	put := func(k string, v any) {
		if v != nil && v != "" {
			ev.Payload[k] = v
		}
	}
	put("client", e.ClientIP)
	put("host", e.Host)
	put("where", e.Location)
	put("param", e.Param)
	put("sample", e.Sample)
	for _, k := range []string{"who_basis", "program", "process_id", "process_user", "started_by", "credential_kind", "credential_fingerprint", "credential_subject",
		"user", "session_id", "call", "app", "library", "log_source", "exe", "in_container"} {
		put(k, e.Detail[k])
	}
	if k, _ := e.Detail["call"].(string); k != "" {
		put("call", shield.CallLabel(k))
	}
}
