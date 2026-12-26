// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/extensions/pinned"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/skills"
)

func skillOut(s skills.Skill) SkillView {
	v := SkillView{ID: s.ID, Name: s.Meta.Name, Description: s.Meta.Description, Version: s.Version(), Enabled: s.Enabled, Builtin: s.Builtin,
		Licence: s.Meta.Licence, Tools: nonNilStrings(s.Meta.Tools), MinLevel: int(s.MinLevel), Scripts: nonNilStrings(s.HasScripts()),
		InstalledFrom: InstalledFromView{Kind: s.Source.Kind, Git: s.Source.Git, Commit: s.Source.Commit, Path: s.Source.Path, Registry: s.Source.Registry, SignedBy: s.Source.SignedBy}}
	if !s.Builtin {
		v.InstalledAt = timePtr(s.InstalledAt)
	}
	return v
}

// sourceErr turns install errors into problems.
func (a *automationAPI) installErr(w http.ResponseWriter, r *http.Request, err error) {
	msg := strings.TrimSpace(redact.String(err.Error()))
	for _, prefix := range []string{pinned.ErrInvalid.Error() + ": ", pinned.ErrUnpinned.Error() + ": ", skills.ErrInvalid.Error() + ": "} {
		msg = strings.TrimPrefix(msg, prefix)
	}
	msg = upperFirst(msg)
	switch {
	case errors.Is(err, pinned.ErrUnpinned):
		writeProblem(w, r, invalidField("commit", msg))
	case errors.Is(err, pinned.ErrInvalid), errors.Is(err, pinned.ErrTooLarge), errors.Is(err, skills.ErrInvalid), errorsIsExtInvalid(err):
		writeProblem(w, r, problemf("invalid", "%s", msg))
	case errors.Is(err, skills.ErrExists), errorsIsExtExists(err):
		writeProblem(w, r, problemf("conflict", "%s", msg))
	default:
		// git failures (no such commit, unreachable host) are the person's
		// input, not a server fault.
		writeProblem(w, r, problemf("invalid", "%s", msg))
	}
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (a *automationAPI) skillErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, skills.ErrNotFound):
		writeProblem(w, r, problemf("not_found", "There is no such skill."))
	case errors.Is(err, skills.ErrBuiltin):
		writeProblem(w, r, problemf("conflict", "Built-in skills cannot be removed. Turn it off instead."))
	case errors.Is(err, skills.ErrChanged):
		writeProblem(w, r, problemf("conflict", "%s", upperFirst(redact.String(err.Error()))))
	default:
		a.s.fail(w, r, err)
	}
}

// GET /skills
func (a *automationAPI) hListSkills(w http.ResponseWriter, r *http.Request) {
	all, err := a.skills.List(r.Context())
	if err != nil {
		a.skillErr(w, r, err)
		return
	}
	out := make([]SkillView, 0, len(all))
	for _, s := range all {
		out = append(out, skillOut(s))
	}
	listPage(w, r, out, true)
}

func sourceIn(b InstallSourceBody) pinned.Source {
	return pinned.Source{Git: strings.TrimSpace(b.Git), Commit: strings.ToLower(strings.TrimSpace(b.Commit)), Subdir: strings.TrimSpace(b.Subdir), Path: strings.TrimSpace(b.Path)}
}

// POST /skills
func (a *automationAPI) hInstallSkill(w http.ResponseWriter, r *http.Request) {
	var body InstallSourceBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	sk, err := a.skills.Install(r.Context(), sourceIn(body), a.s.o.Actor)
	if err != nil {
		a.installErr(w, r, err)
		return
	}
	a.s.audit(r, "skills.install", "Installed skill "+sk.Meta.Name+" (turned off)", map[string]any{"skill_id": sk.ID, "source": sk.Source})
	writeJSON(w, http.StatusCreated, skillOut(sk))
}

// GET /skills/{skill_id}
func (a *automationAPI) hGetSkill(w http.ResponseWriter, r *http.Request) {
	sk, err := a.skills.Get(r.Context(), r.PathValue("skill_id"))
	if err != nil {
		a.skillErr(w, r, err)
		return
	}
	body, err := a.skills.Instructions(sk)
	if err != nil {
		a.skillErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, SkillDetailView{SkillView: skillOut(sk), Instructions: body, Files: nonNilStrings(sk.Files)})
}

// PATCH /skills/{skill_id}
func (a *automationAPI) hSetSkillEnabled(w http.ResponseWriter, r *http.Request) {
	var body SetEnabledBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.Enabled == nil {
		writeProblem(w, r, invalidField("enabled", "Say whether the skill is on or off."))
		return
	}
	sk, err := a.skills.SetEnabled(r.Context(), r.PathValue("skill_id"), *body.Enabled, a.s.o.Actor)
	if err != nil {
		a.skillErr(w, r, err)
		return
	}
	verb := "Turned off"
	if sk.Enabled {
		verb = "Turned on"
	}
	a.s.audit(r, "skills.set_enabled", verb+" skill "+sk.Meta.Name, map[string]any{"skill_id": sk.ID, "enabled": sk.Enabled, "reason": body.Reason})
	writeJSON(w, http.StatusOK, skillOut(sk))
}

// DELETE /skills/{skill_id}
func (a *automationAPI) hRemoveSkill(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("skill_id")
	sk, err := a.skills.Get(r.Context(), id)
	if err == nil {
		err = a.skills.Remove(r.Context(), id)
	}
	if err != nil {
		a.skillErr(w, r, err)
		return
	}
	a.s.audit(r, "skills.remove", "Removed skill "+sk.Meta.Name, map[string]any{"skill_id": id})
	w.WriteHeader(http.StatusNoContent)
}
