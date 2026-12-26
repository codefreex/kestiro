// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"net/http"
	"strconv"

	"github.com/codefreex/kestiro/pkg/ti"
)

// Threat-intelligence early-warning alerts (PRD 17). The continuous CVE-intel
// runner raises one alert per new or newly dangerous advisory that affects a
// dependency; a flaw being exploited in the wild reads "Act now". These
// endpoints let the console show the open alerts and mark one as seen. An
// alert is a lead, never a verified finding.

func (s *Server) intelDB() *ti.DB { return ti.Open(s.o.DB) }

func intelAlertView(a ti.Alert) IntelAlert {
	v := IntelAlert{
		ID: a.ID, Priority: a.Priority, PriorityText: ti.PriorityText(a.Priority),
		Project: a.Project, Advisory: a.Advisory, Ecosystem: a.Ecosystem, Package: a.Package,
		Version: a.Version, Title: a.Title, Reason: a.Reason, SignalAt: a.SignalAt, CreatedAt: a.CreatedAt,
	}
	if !a.AckedAt.IsZero() {
		v.Acknowledged = true
		v.AcknowledgedAt = timePtr(a.AckedAt)
	}
	return v
}

// GET /coverage/intel/alerts
func (s *Server) hListIntelAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	includeAcked := q.Get("include_acked") == "true" || q.Get("include_acked") == "1"
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeProblem(w, r, invalidField("limit", "limit must be between 1 and 200."))
			return
		}
		limit = n
	}
	alerts, err := s.intelDB().Alerts(r.Context(), q.Get("project"), includeAcked, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := ItemList[IntelAlert]{Items: []IntelAlert{}}
	for _, a := range alerts {
		out.Items = append(out.Items, intelAlertView(a))
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /coverage/intel/alerts/{alert_id}/ack
func (s *Server) hAckIntelAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("alert_id")
	if err := s.intelDB().AckAlert(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "coverage.intel_alert_acknowledged", "Marked advisory alert "+id+" as seen", nil)
	w.WriteHeader(http.StatusNoContent)
}
