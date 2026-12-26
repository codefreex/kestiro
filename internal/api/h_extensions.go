// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/extensions"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/redact"
)

func errorsIsExtInvalid(err error) bool { return errors.Is(err, extensions.ErrInvalid) }
func errorsIsExtExists(err error) bool  { return errors.Is(err, extensions.ErrExists) }

func extOut(e extensions.Extension) ExtensionView {
	return ExtensionView{ID: e.ID, Name: e.Manifest.Name, Kind: e.Manifest.Kind, Description: e.Manifest.Description, Version: e.Version(),
		Licence: e.Manifest.Licence, Enabled: e.Enabled, Review: e.Review(), ToolCount: len(e.Tools()),
		InstalledFrom: InstalledFromView{Kind: e.Source.Kind, Git: e.Source.Git, Commit: e.Source.Commit, Path: e.Source.Path},
		InstalledAt:   timePtr(e.InstalledAt)}
}

func extDetailOut(e extensions.Extension) ExtensionDetailView {
	c := e.Manifest.Capabilities()
	d := ExtensionDetailView{ExtensionView: extOut(e), Tools: []ExtensionToolView{}, ToolsDigest: e.Digest(), Files: nonNilStrings(e.Files),
		Capabilities: ExtensionCapabilitiesView{Servers: nonNilStrings(c.Servers), Commands: nonNilStrings(c.Commands), Remote: nonNilStrings(c.Remote),
			Credentials: nonNilStrings(c.Credentials), Network: nonNilStrings(c.Network), Filesystem: c.Filesystem},
		ApprovedBy: e.ApprovedBy, ApprovedAt: timePtr(e.ApprovedAt)}
	for _, t := range e.Tools() {
		d.Tools = append(d.Tools, ExtensionToolView{Server: t.Server, Name: t.Name, Description: t.Description, Hash: t.Hash, State: t.State})
	}
	return d
}

func (a *automationAPI) extErr(w http.ResponseWriter, r *http.Request, err error) {
	msg := upperFirst(redact.String(err.Error()))
	switch {
	case errors.Is(err, extensions.ErrNotFound):
		writeProblem(w, r, problemf("not_found", "There is no such extension."))
	case errors.Is(err, extensions.ErrPlanChanged):
		writeProblem(w, r, problemf("plan_changed", "The extension's tools changed since you looked. Look at them again before approving."))
	case errors.Is(err, extensions.ErrNeedsApproval):
		writeProblem(w, r, problemf("conflict", "Approve the extension's tools before turning it on."))
	case errors.Is(err, extensions.ErrChanged):
		writeProblem(w, r, problemf("conflict", "%s. It stays blocked until you approve the new tools.", strings.TrimSuffix(msg, ".")))
	case errors.Is(err, extensions.ErrDisabled):
		writeProblem(w, r, problemf("conflict", "Turn the extension on first."))
	case errors.Is(err, extensions.ErrNotGit):
		writeProblem(w, r, problemf("conflict", "Only an extension installed from git can move to another commit. Remove it and install the new folder instead."))
	default:
		a.installErr(w, r, err)
	}
}

// GET /extensions
func (a *automationAPI) hListExtensions(w http.ResponseWriter, r *http.Request) {
	all, err := a.exts.List(r.Context())
	if err != nil {
		a.s.fail(w, r, err)
		return
	}
	out := make([]ExtensionView, 0, len(all))
	for _, e := range all {
		out = append(out, extOut(e))
	}
	listPage(w, r, out, true)
}

// POST /extensions
func (a *automationAPI) hInstallExtension(w http.ResponseWriter, r *http.Request) {
	var body InstallSourceBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	e, err := a.exts.Install(r.Context(), sourceIn(body))
	if err != nil {
		a.extErr(w, r, err)
		return
	}
	a.s.audit(r, "extensions.install", "Installed extension "+e.Manifest.Name+" (off, not approved)", map[string]any{"extension_id": e.ID, "source": e.Source})
	writeJSON(w, http.StatusCreated, extOut(e))
}

// GET /extensions/{extension_id}
func (a *automationAPI) hGetExtension(w http.ResponseWriter, r *http.Request) {
	e, err := a.exts.Get(r.Context(), r.PathValue("extension_id"))
	if err != nil {
		a.extErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, extDetailOut(e))
}

// PATCH /extensions/{extension_id}
func (a *automationAPI) hSetExtensionEnabled(w http.ResponseWriter, r *http.Request) {
	var body SetEnabledBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.Enabled == nil {
		writeProblem(w, r, invalidField("enabled", "Say whether the extension is on or off."))
		return
	}
	e, err := a.exts.SetEnabled(r.Context(), r.PathValue("extension_id"), *body.Enabled)
	if err != nil {
		a.extErr(w, r, err)
		return
	}
	verb := "Turned off"
	if e.Enabled {
		verb = "Turned on"
	}
	a.s.audit(r, "extensions.set_enabled", verb+" extension "+e.Manifest.Name, map[string]any{"extension_id": e.ID, "enabled": e.Enabled, "reason": body.Reason})
	writeJSON(w, http.StatusOK, extOut(e))
}

// DELETE /extensions/{extension_id}
func (a *automationAPI) hRemoveExtension(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("extension_id")
	e, err := a.exts.Get(r.Context(), id)
	if err == nil {
		err = a.exts.Remove(r.Context(), id)
	}
	if err != nil {
		a.extErr(w, r, err)
		return
	}
	a.s.audit(r, "extensions.remove", "Removed extension "+e.Manifest.Name, map[string]any{"extension_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// POST /extensions/{extension_id}/approve
func (a *automationAPI) hApproveExtension(w http.ResponseWriter, r *http.Request) {
	var body ApproveExtensionBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if strings.TrimSpace(body.ToolsDigest) == "" {
		writeProblem(w, r, invalidField("tools_digest", "Send the digest of the tools you looked at."))
		return
	}
	// Approving also pins the tools in Guard, so its own check agrees.
	if _, err := a.gateway(r.Context()); err != nil {
		a.s.fail(w, r, err)
		return
	}
	e, err := a.exts.Approve(r.Context(), r.PathValue("extension_id"), body.ToolsDigest, a.s.o.Actor)
	if err != nil {
		a.extErr(w, r, err)
		return
	}
	a.s.audit(r, "extensions.approve", "Approved the tools of extension "+e.Manifest.Name, map[string]any{"extension_id": e.ID, "tools_digest": body.ToolsDigest, "reason": body.Reason})
	writeJSON(w, http.StatusOK, extDetailOut(e))
}

// POST /extensions/{extension_id}/update
func (a *automationAPI) hUpdateExtension(w http.ResponseWriter, r *http.Request) {
	var body UpdateExtensionBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	e, d, err := a.exts.Update(r.Context(), r.PathValue("extension_id"), body.Commit)
	if err != nil {
		a.extErr(w, r, err)
		return
	}
	a.s.audit(r, "extensions.update", "Moved extension "+e.Manifest.Name+" to another commit", map[string]any{"extension_id": e.ID, "from": d.From, "to": d.To})
	writeJSON(w, http.StatusOK, ExtensionUpdateView{Extension: extDetailOut(e), Diff: ExtensionDiffView{From: d.From, To: d.To,
		AddedTools: nonNilStrings(d.AddedTools), RemovedTools: nonNilStrings(d.RemovedTools), ChangedTools: nonNilStrings(d.ChangedTools),
		NewCredentials: nonNilStrings(d.NewCredentials), NewNetwork: nonNilStrings(d.NewNetwork), NewCommands: nonNilStrings(d.NewCommands)}})
}

// extensionCheckOptions lets tests reach a loopback test server.
var extensionCheckOptions = func(o *extensions.ConnectOptions) {}

// POST /extensions/{extension_id}/check
func (a *automationAPI) hCheckExtension(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("extension_id")
	e, err := a.exts.Get(r.Context(), id)
	if err != nil {
		a.extErr(w, r, err)
		return
	}
	if err := e.Usable(); err != nil {
		a.extErr(w, r, err)
		return
	}
	gw, err := a.gateway(r.Context())
	if err != nil {
		a.s.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	ident := gateway.Identity{Agent: "extension-check-" + id, Team: "extensions", Source: "extension"}
	var checkErr error
	for _, srv := range e.Manifest.Servers {
		o := extensions.ConnectOptions{Server: srv.Name, Guard: gw, Identity: ident, Secret: a.conns.Secret}
		extensionCheckOptions(&o)
		sess, err := a.exts.Connect(ctx, id, o)
		if err != nil {
			checkErr = err
			break
		}
		_ = sess.Close()
	}
	e, _ = a.exts.Get(r.Context(), id)
	a.s.audit(r, "extensions.check", "Checked the tools of extension "+e.Manifest.Name, map[string]any{"extension_id": id, "review": e.Review()})
	if checkErr != nil && !errors.Is(checkErr, extensions.ErrChanged) {
		writeProblem(w, r, problemf("conflict", "The extension could not be checked: %s", redact.String(checkErr.Error())))
		return
	}
	writeJSON(w, http.StatusOK, extDetailOut(e))
}
