// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"net/http"
	"strconv"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Middleware protects a Go web app from inside the process with the same
// rules, modes and temporary rules as the proxy (MON-002 for Go apps):
//
//	eng := shield.NewEngine(shield.DefaultPolicy(), nil)
//	http.ListenAndServe(":8080", shield.Middleware(eng, sink)(appHandler))
//
// Monitor mode records and passes the request on; block mode refuses it.
func Middleware(e *Engine, sink Sink) func(http.Handler) http.Handler {
	note := newThrottle(10 * time.Second)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqID := newRequestID()
			w.Header().Set(RequestIDHeader, reqID)
			pol := e.Policy()
			client := e.ClientIP(r)
			body, truncated, err := readBody(r, pol.MaxBodyInspect)
			if err != nil {
				writePage(w, http.StatusBadRequest, "Request could not be read", "The request body could not be read.", reqID)
				return
			}
			var v Verdict
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						v = Verdict{} // fail open on an inspection bug
					}
				}()
				v = e.Inspect(Request{R: r, Body: body, Truncated: truncated, ClientIP: client})
			}()
			if v.Tripwire != nil {
				// A planted decoy was touched (MON-014): always recorded as a
				// top-priority event, as the proxy does.
				if sink != nil {
					sink.Record(Event{At: time.Now().UTC(), Source: SourceApp, Category: CatTripwire,
						RuleID: "tripwire." + v.Tripwire.Kind, Title: "Tripwire touched: " + v.Tripwire.Name,
						Severity: core.SevCritical, Action: ActionAlert, Mode: pol.Mode, Method: r.Method, Host: r.Host,
						Path: r.URL.Path, ClientIP: client, UserAgent: r.UserAgent(), RequestID: reqID,
						Detail: map[string]any{"tripwire_id": v.Tripwire.ID, "how": v.Tripwire.How}})
				}
				if v.Tripwire.How == "route" {
					writeDecoy(w)
					return
				}
			}
			if prim := v.Primary(); prim != nil && sink != nil {
				action := ActionLogged
				if v.Block {
					action = ActionBlocked
				}
				if prim.Category != CatRate || note.allow(client, time.Now()) {
					sink.Record(Event{At: time.Now().UTC(), Source: SourceApp, Category: prim.Category,
						RuleID: prim.RuleID, Title: prim.Title, Severity: prim.Severity, Action: action,
						Mode: prim.Mode, Method: r.Method, Host: r.Host, Path: r.URL.Path, Location: prim.Where,
						Param: prim.Name, Sample: prim.Sample, ClientIP: client, UserAgent: r.UserAgent(),
						RequestID: reqID, TempRuleID: prim.TempRuleID})
				}
			}
			if v.Block {
				if v.Status == http.StatusTooManyRequests && v.RetryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(int(v.RetryAfter/time.Second)+1))
				}
				writePage(w, v.Status, "Request blocked", "This request was blocked by Kestiro runtime monitoring.", reqID)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
