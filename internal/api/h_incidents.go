// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/incident"
)

func regimeEnum(key string) string {
	switch {
	case key == "gdpr":
		return "gdpr"
	case key == "nis2":
		return "nis2"
	case key == "dora":
		return "dora"
	case strings.HasPrefix(key, "cra"):
		return "cra"
	case strings.HasPrefix(key, "sec"):
		return "sec"
	case strings.HasPrefix(key, "hipaa"):
		return "hipaa"
	case strings.HasPrefix(key, "us-state"), strings.HasPrefix(key, "state"):
		return "state_breach"
	}
	return "other"
}

func (s *Server) toIncident(ctx context.Context, inc *incident.Incident) Incident {
	out := Incident{ID: inc.ID, Title: inc.Title, Kind: "security_incident", Severity: string(inc.Severity), Status: "open",
		StartedAt: inc.CreatedAt.UTC(), DetectedBy: inc.OpenedBy, ClosedAt: timePtr(inc.ClosedAt)}
	if t, ok := inc.Milestones[incident.MilestoneAwareness]; ok {
		out.DetectedAt = timePtr(t)
		if t.Before(out.StartedAt) {
			out.StartedAt = t.UTC()
		}
	}
	if t, ok := inc.Milestones[incident.MilestoneContained]; ok {
		out.ContainedAt = timePtr(t)
		out.Status = "contained"
	}
	if _, ok := inc.Milestones[incident.MilestoneResolved]; ok {
		out.Status = "recovered"
	}
	if inc.Status == incident.StatusClosed {
		out.Status = "closed"
	}
	if filings, err := s.incidents.Filings(ctx, inc.ID); err == nil {
		for _, c := range incident.Clocks(inc, filings, s.now()) {
			if c.DueAt.IsZero() || c.State == incident.ClockFiled || c.State == incident.ClockWaiting {
				continue
			}
			if out.NextDeadlineAt == nil || c.DueAt.Before(*out.NextDeadlineAt) {
				out.NextDeadlineAt = timePtr(c.DueAt)
			}
		}
	}
	return out
}

// GET /incidents
func (s *Server) hListIncidents(w http.ResponseWriter, r *http.Request) {
	st := r.URL.Query().Get("status")
	if st != "" && st != "open" && st != "contained" && st != "recovered" && st != "closed" {
		writeProblem(w, r, invalidField("status", "status must be open, contained, recovered or closed."))
		return
	}
	list, err := s.incidents.List(r.Context(), true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []Incident{}
	for i := range list {
		x := s.toIncident(r.Context(), &list[i])
		if st == "" || x.Status == st {
			out = append(out, x)
		}
	}
	listPage(w, r, out, true)
}

func (s *Server) getIncident(ctx context.Context, id string) (*incident.Incident, error) {
	inc, err := s.incidents.Get(ctx, id)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no incident") || strings.Contains(strings.ToLower(err.Error()), "not found") {
			return nil, problemf("not_found", "There is no such incident.")
		}
		return nil, err
	}
	return inc, nil
}

// GET /incidents/{incident_id}
func (s *Server) hGetIncident(w http.ResponseWriter, r *http.Request) {
	inc, err := s.getIncident(r.Context(), r.PathValue("incident_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.toIncident(r.Context(), inc))
}

// GET /incidents/{incident_id}/timeline
func (s *Server) hIncidentTimeline(w http.ResponseWriter, r *http.Request) {
	inc, err := s.getIncident(r.Context(), r.PathValue("incident_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	evs, err := s.incidents.Timeline(r.Context(), inc.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []TimelineEntry{}
	for _, e := range evs {
		kind := "kestiro"
		switch e.Source {
		case "person", "cli", "console", "":
			kind = "human"
		case "guard":
			kind = "system"
		}
		title := e.Text
		if e.Kind == "milestone" {
			title = incident.MilestoneText(strings.TrimSpace(e.Text))
			if title == "" {
				title = e.Text
			}
		}
		out = append(out, TimelineEntry{ID: fmt.Sprintf("%s-%d", inc.ID, e.Seq), TS: e.At.UTC(), Kind: e.Kind, Title: title,
			Actor: Actor{Kind: kind, Name: firstNonEmpty(e.Actor, "Unknown")}})
	}
	listPage(w, r, out, true)
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

func deadlineID(c incident.Clock) string { return c.Regime + "." + c.Report }

func (s *Server) toDeadline(inc *incident.Incident, c incident.Clock) (Deadline, bool) {
	if c.State == incident.ClockWaiting || c.DueAt.IsZero() {
		return Deadline{}, false // the clock has not started; there is no date to show
	}
	d := Deadline{ID: deadlineID(c), Regime: regimeEnum(c.Regime), Label: c.Title, StartedAt: c.StartedAt.UTC(), DueAt: c.DueAt.UTC(),
		Status: "running", Recipient: c.Recipient, LegalReference: c.Reference, Content: c.Content, Note: c.Note}
	if c.RegimeName != "" && !strings.Contains(d.Label, c.RegimeName) {
		d.Label = c.RegimeName + ": " + c.Title
	}
	if d.StartedAt.IsZero() {
		d.StartedAt = inc.CreatedAt.UTC()
	}
	switch c.State {
	case incident.ClockOverdue:
		d.Status = "missed"
	case incident.ClockFiled:
		d.Status = "filed"
	}
	if c.Filed != nil {
		d.Status = "filed"
		d.FiledAt = timePtr(c.Filed.FiledAt)
		d.FiledBy = &Actor{Kind: "human", Name: c.Filed.FiledBy}
		d.Reference = c.Filed.Reference
	}
	return d, true
}

func (s *Server) clocks(ctx context.Context, inc *incident.Incident) ([]incident.Clock, error) {
	filings, err := s.incidents.Filings(ctx, inc.ID)
	if err != nil {
		return nil, err
	}
	return incident.Clocks(inc, filings, s.now()), nil
}

// GET /incidents/{incident_id}/deadlines
func (s *Server) hIncidentDeadlines(w http.ResponseWriter, r *http.Request) {
	inc, err := s.getIncident(r.Context(), r.PathValue("incident_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cs, err := s.clocks(r.Context(), inc)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := ItemList[Deadline]{Items: []Deadline{}}
	for _, c := range cs {
		if d, ok := s.toDeadline(inc, c); ok {
			out.Items = append(out.Items, d)
		}
	}
	sort.SliceStable(out.Items, func(i, j int) bool { return out.Items[i].DueAt.Before(out.Items[j].DueAt) })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) findClock(ctx context.Context, inc *incident.Incident, id string) (*incident.Clock, error) {
	cs, err := s.clocks(ctx, inc)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if deadlineID(c) == id {
			c := c
			return &c, nil
		}
	}
	return nil, problemf("not_found", "This incident has no such deadline.")
}

// GET /incidents/{incident_id}/deadlines/{deadline_id}/draft
func (s *Server) hDeadlineDraft(w http.ResponseWriter, r *http.Request) {
	inc, err := s.getIncident(r.Context(), r.PathValue("incident_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.findClock(r.Context(), inc, r.PathValue("deadline_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tl, err := s.incidents.Timeline(r.Context(), inc.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(incident.Draft(inc, *c, tl, s.now())))
}

// POST /incidents/{incident_id}/deadlines/{deadline_id}/filed
func (s *Server) hDeadlineFiled(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reference string `json:"reference"`
		By        string `json:"by"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if strings.TrimSpace(body.Reference) == "" {
		writeProblem(w, r, invalidField("reference", "Enter the receipt or case number from the regulator."))
		return
	}
	inc, err := s.getIncident(r.Context(), r.PathValue("incident_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.findClock(r.Context(), inc, r.PathValue("deadline_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if c.State == incident.ClockWaiting || c.DueAt.IsZero() {
		writeProblem(w, r, problemf("conflict", "This deadline has not started yet, so there is nothing to file."))
		return
	}
	by := firstNonEmpty(strings.TrimSpace(body.By), s.o.Actor)
	if _, err := s.incidents.RecordFiling(r.Context(), inc.ID, c.Regime, c.Report, by, strings.TrimSpace(body.Reference), s.now()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "incident.filed", "Recorded a filing for "+inc.ID+" ("+deadlineID(*c)+")", map[string]any{"by": by})
	nc, err := s.findClock(r.Context(), inc, deadlineID(*c))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, _ := s.toDeadline(inc, *nc)
	s.bus.Publish(RuntimeEvent{Source: "system", Kind: "incident.filed", ActorKind: "human", ActorName: by,
		Title: "Recorded that " + d.Label + " was filed", Subject: &SubjectRef{Type: "incident", ID: inc.ID, Label: inc.Title}})
	writeJSON(w, http.StatusOK, d)
}
