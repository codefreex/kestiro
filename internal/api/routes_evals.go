// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
)

// mountEvals registers the routes of WP-4: AI red-team campaigns and
// evaluations ("Model tests" in the console). The contract is
// docs/api/fragments/evals.openapi.yaml. Runs start in the background with
// s.runCtx and are tracked in s.wg; a kill switch stop that covers all
// agents, the model-tests team or a campaign's agent ends them.
func (s *Server) mountEvals(mux *http.ServeMux) {
	es := newEvalState(s)
	// Runs left queued or running by a console that ended are not running.
	_ = es.st.FailUnfinished(context.Background())
	const v = "/api/v1/model-tests"
	h := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, f) }
	h("GET "+v+"/campaigns", es.hList)
	h("POST "+v+"/campaigns", es.hCreate)
	h("GET "+v+"/campaigns/{campaign_id}", es.hGet)
	h("DELETE "+v+"/campaigns/{campaign_id}", es.hDelete)
	h("GET "+v+"/campaigns/{campaign_id}/runs", es.hListRuns)
	h("POST "+v+"/campaigns/{campaign_id}/runs", es.hStartRun)
	h("GET "+v+"/runs/{test_run_id}", es.hGetRun)
	h("POST "+v+"/runs/{test_run_id}/stop", es.hStopRun)
	h("GET "+v+"/runs/{test_run_id}/cases", es.hCases)
	h("GET "+v+"/runs/{test_run_id}/cases/{case_id}/trace", es.hTrace)
	h("GET "+v+"/runs/{test_run_id}/report", es.hReport)
	h("GET "+v+"/matrix", es.hMatrix)
	h("GET "+v+"/trend", es.hTrend)
	h("GET "+v+"/library", es.hLibrary)
	s.wg.Add(1)
	go func() { defer s.wg.Done(); es.watchKill(s.runCtx) }()
}
