// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/redact"
)

func connOut(c connectors.Status) ConnectorView {
	v := ConnectorView{ID: c.ID, Name: c.Name, Category: c.Category, CategoryName: connectors.CategoryName(c.Category), Icon: c.Icon,
		Connected: c.Connected, NeedsURL: c.NeedsURL, TokenHelp: c.TokenHelp, SharesModelKey: c.SharesModelKey,
		Account: c.Account, BaseURL: c.BaseURL, CheckedAt: timePtr(c.CheckedAt), RequestedBy: []string{}, Tools: []ConnectorTool{},
		RunsOn: []string{"this_computer"}, State: "available"}
	for _, t := range connectors.ToolsOf(c.ID) {
		v.Tools = append(v.Tools, ConnectorTool{Name: t.Name, Description: t.Description, Write: t.Write})
	}
	v.Callable = len(v.Tools) > 0
	if c.Connected {
		v.State = "connected"
	}
	return v
}

// withRequests marks connectors an installed extension reads. One that is
// not connected, or whose extension is not approved yet, needs the
// person's OK.
func (a *automationAPI) withRequests(r *http.Request, items []ConnectorView) {
	exts, err := a.exts.List(r.Context())
	if err != nil {
		return
	}
	for i := range items {
		for _, e := range exts {
			for _, c := range e.Manifest.Credentials {
				if c != items[i].ID {
					continue
				}
				items[i].RequestedBy = append(items[i].RequestedBy, e.Manifest.Name)
				if !items[i].Connected || e.Review() != "approved" {
					items[i].State = "needs_approval"
				}
			}
		}
	}
}

func (a *automationAPI) connErr(w http.ResponseWriter, r *http.Request, err error) {
	msg := upperFirst(redact.String(err.Error()))
	for _, pre := range []string{"Invalid connector settings: ", "The service did not accept the token: "} {
		msg = strings.TrimPrefix(msg, pre)
	}
	switch {
	case errors.Is(err, connectors.ErrUnknown):
		writeProblem(w, r, problemf("not_found", "Kestiro has no connector by that name."))
	case errors.Is(err, connectors.ErrInvalid):
		writeProblem(w, r, problemf("invalid", "%s", upperFirst(msg)))
	case errors.Is(err, connectors.ErrRejected):
		writeProblem(w, r, invalidField("token", "The service did not accept the token: "+msg))
	default:
		writeProblem(w, r, problemf("invalid", "%s", msg))
	}
}

// GET /connectors
func (a *automationAPI) hListConnectors(w http.ResponseWriter, r *http.Request) {
	all, err := a.conns.List(r.Context())
	if err != nil {
		a.s.fail(w, r, err)
		return
	}
	out := make([]ConnectorView, 0, len(all))
	for _, c := range all {
		out = append(out, connOut(c))
	}
	a.withRequests(r, out)
	cats := make([]ConnectorCategory, 0, len(connectors.Categories))
	for _, c := range connectors.Categories {
		cats = append(cats, ConnectorCategory{ID: c.ID, Name: c.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "categories": cats})
}

// POST /connectors/{connector_id}/connect
func (a *automationAPI) hConnect(w http.ResponseWriter, r *http.Request) {
	var body ConnectBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if strings.TrimSpace(body.Token) == "" {
		writeProblem(w, r, invalidField("token", "Paste the token."))
		return
	}
	c, err := a.conns.Connect(r.Context(), r.PathValue("connector_id"), body.Token, body.BaseURL, a.s.o.Actor)
	if err != nil {
		a.connErr(w, r, err)
		return
	}
	// The audit entry names the service and account, never the token.
	a.s.audit(r, "connectors.connect", "Connected "+c.Name, map[string]any{"connector_id": c.ID, "account": c.Account})
	writeJSON(w, http.StatusOK, connOut(c))
}

// POST /connectors/{connector_id}/disconnect
func (a *automationAPI) hDisconnect(w http.ResponseWriter, r *http.Request) {
	c, err := a.conns.Disconnect(r.Context(), r.PathValue("connector_id"))
	if err != nil {
		a.connErr(w, r, err)
		return
	}
	a.s.audit(r, "connectors.disconnect", "Disconnected "+c.Name, map[string]any{"connector_id": c.ID})
	writeJSON(w, http.StatusOK, connOut(c))
}
