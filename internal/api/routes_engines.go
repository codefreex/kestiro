// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"sync"

	"github.com/codefreex/kestiro/pkg/binary"
	"github.com/codefreex/kestiro/pkg/binary/analyze"
	"github.com/codefreex/kestiro/pkg/fuzz"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// Seams the engine routes use, replaced in tests: the machine the tools are
// detected on, the sandboxes fuzz runs use, and the analysis backends.
var (
	engineToolEnv   = toolchain.SystemEnv
	engineSandboxes = func() []sandbox.Runner { return sandbox.DefaultRunners() }
	engineBackends  map[string]analyze.Backend
)

// engineState is what the engine routes share.
type engineState struct {
	s        *Server
	binaries *binary.Store
	runs     *fuzz.Store

	mu      sync.Mutex
	tools   *ToolList
	cancels map[string]context.CancelFunc
}

// mountEngines registers the routes of WP-3: tools, binary analysis,
// fuzzing, the proof timeline and variants. The contract is
// docs/api/fragments/engines.openapi.yaml. Analyses and fuzz runs start in
// the background with s.runCtx and are tracked in s.wg.
func (s *Server) mountEngines(mux *http.ServeMux) {
	es := &engineState{s: s, binaries: binary.NewStore(s.o.DB), runs: fuzz.NewStore(s.o.DB), cancels: map[string]context.CancelFunc{}}
	// Work left unfinished by a console that ended is not running.
	_ = es.binaries.FailUnfinished(context.Background())
	_ = es.runs.FailUnfinished(context.Background())
	const v = "/api/v1"
	h := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, f) }
	h("GET "+v+"/tools", es.hListTools)
	h("POST "+v+"/tools/detect", es.hDetectTools)
	h("GET "+v+"/binary/analyses", es.hListBinary)
	h("POST "+v+"/binary/analyses", es.hStartBinary)
	h("GET "+v+"/binary/analyses/{analysis_id}", es.hGetBinary)
	h("GET "+v+"/fuzz/runs", es.hListFuzz)
	h("POST "+v+"/fuzz/runs", es.hStartFuzz)
	h("GET "+v+"/fuzz/runs/{fuzz_run_id}", es.hGetFuzz)
	h("POST "+v+"/fuzz/runs/{fuzz_run_id}/stop", es.hStopFuzz)
	h("POST "+v+"/fuzz/runs/{fuzz_run_id}/resume", es.hResumeFuzz)
	h("GET "+v+"/findings/{finding_id}/proof-timeline", es.hProofTimeline)
	h("GET "+v+"/findings/{finding_id}/variants", es.hListVariants)
	h("POST "+v+"/findings/{finding_id}/variants/hunt", es.hHuntVariants)
}

// track runs f in the background until the server closes.
func (es *engineState) track(f func(ctx context.Context)) {
	s := es.s
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		f(s.runCtx)
	}()
}
