// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/skills"
	"github.com/codefreex/kestiro/pkg/skills/registry"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// SkillRegistries installs skills and Guard policies from signed registries.
func SkillRegistries(db *store.DB, sk *skills.Store, gp guard.Paths, offline bool) *registry.Client {
	return &registry.Client{DB: db, Skills: sk, Now: sk.Now, Offline: offline, Policies: func(id string, raw []byte) error {
		_, err := watchers.Policies{Paths: gp}.Add(id, raw)
		return err
	}}
}

// registryCheckEvery is how often the registries that skills came from are
// asked whether a version was withdrawn.
const registryCheckEvery = 6 * time.Hour

func (a *automationAPI) registries() *registry.Client {
	return SkillRegistries(a.s.o.DB, a.skills, a.s.gpaths, a.s.o.Alerts.Offline)
}

// mountRegistries registers the signed registries of skills and policies.
func (a *automationAPI) mountRegistries(mux *http.ServeMux) {
	const v = "/api/v1/skill-registries"
	person := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, a.s.personOnly(f)) }
	mux.HandleFunc("GET "+v, a.hListRegistries)
	person("POST "+v, a.hAddRegistry)
	person("DELETE "+v+"/{registry_name}", a.hRemoveRegistry)
	mux.HandleFunc("GET "+v+"/{registry_name}/items", a.hRegistryItems)
	mux.HandleFunc("GET "+v+"/{registry_name}/items/{item_kind}/{item_id}", a.hReviewRegistryItem)
	person("POST "+v+"/{registry_name}/install", a.hInstallRegistryItem)

	a.s.wg.Add(1)
	go func() { defer a.s.wg.Done(); a.watchWithdrawn(a.s.runCtx) }()
}

// watchWithdrawn turns off skills whose version was withdrawn by the people
// who signed it. Scheduled jobs that use one pause and say so.
func (a *automationAPI) watchWithdrawn(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.checkWithdrawn(ctx)
		t.Reset(registryCheckEvery)
	}
}

func (a *automationAPI) checkWithdrawn(ctx context.Context) {
	all, err := a.skills.List(ctx)
	if err != nil {
		a.s.logf("skills: %v", err)
		return
	}
	asked := map[string]bool{}
	for _, sk := range all {
		name := sk.Source.Registry
		if name == "" || asked[name] {
			continue
		}
		asked[name] = true
		gone, err := a.registries().Withdrawn(ctx, name)
		if err != nil {
			a.s.logf("skills: %s", redact.String(err.Error()))
		}
		for id, why := range gone {
			a.s.logf("skills: %s was withdrawn by its maintainers and is off: %s", id, redact.String(why))
		}
	}
}

func registryOut(r registry.Registry) SkillRegistryView {
	return SkillRegistryView{Name: r.Name, Location: r.Location, Official: r.Official, Keys: nonNilStrings(r.Keys), Need: r.Need, CheckedAt: timePtr(r.CheckedAt), Ready: len(r.Keys) >= r.Need}
}

func registryItemOut(it registry.Item, sk map[string]skills.Skill, pol map[string]string) RegistryItemView {
	v := RegistryItemView{Kind: it.Kind, ID: it.ID, Name: it.Name, Description: it.Description, Version: it.Version, Licence: it.Licence,
		Tools: nonNilStrings(it.Tools), MinLevel: it.MinLevel, Digest: it.Digest}
	if it.Kind == registry.KindGuardPolicy {
		if _, ok := pol[it.ID]; ok {
			v.Installed = "installed"
		}
		return v
	}
	if s, ok := sk[it.ID]; ok {
		if v.Blocked = registry.Blocked(s); v.Blocked == "" {
			v.Installed, v.UpToDate = s.Version(), s.Digest == it.Digest
		}
	}
	return v
}

func (a *automationAPI) registryErr(w http.ResponseWriter, r *http.Request, err error) {
	msg := upperFirst(redact.String(err.Error())) + "."
	switch {
	case errors.Is(err, registry.ErrUnsigned), errors.Is(err, registry.ErrTampered), errors.Is(err, registry.ErrOld),
		errors.Is(err, registry.ErrRevoked), errors.Is(err, registry.ErrNoKeys), errors.Is(err, registry.ErrMoved):
		writeProblem(w, r, problemf("conflict", "%s", msg))
	case errors.Is(err, registry.ErrNoItem):
		writeProblem(w, r, problemf("not_found", "%s", msg))
	default:
		// An unreachable address or a bad name is the person's input.
		writeProblem(w, r, problemf("invalid", "%s", msg))
	}
}

// GET /skill-registries
func (a *automationAPI) hListRegistries(w http.ResponseWriter, r *http.Request) {
	all, err := a.registries().List(r.Context())
	if err != nil {
		a.s.fail(w, r, err)
		return
	}
	out := make([]SkillRegistryView, 0, len(all))
	for _, x := range all {
		out = append(out, registryOut(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// POST /skill-registries
func (a *automationAPI) hAddRegistry(w http.ResponseWriter, r *http.Request) {
	var b SkillRegistryBody
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	x, err := a.registries().Add(r.Context(), b.Name, b.Location, b.Keys, b.Need, a.s.o.Actor)
	if err != nil {
		a.registryErr(w, r, err)
		return
	}
	a.s.audit(r, "skills.registry.add", "Added the registry "+x.Name, map[string]any{"location": x.Location, "keys": x.Keys, "need": x.Need})
	writeJSON(w, http.StatusCreated, registryOut(x))
}

// DELETE /skill-registries/{registry_name}
func (a *automationAPI) hRemoveRegistry(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("registry_name")
	if err := a.registries().Remove(r.Context(), name); err != nil {
		a.registryErr(w, r, err)
		return
	}
	a.s.audit(r, "skills.registry.remove", "Removed the registry "+name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// GET /skill-registries/{registry_name}/items
func (a *automationAPI) hRegistryItems(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("registry_name")
	ix, by, err := a.registries().Open(ctx, name)
	if err != nil {
		a.registryErr(w, r, err)
		return
	}
	have := map[string]skills.Skill{}
	all, err := a.skills.List(ctx)
	if err != nil {
		a.s.fail(w, r, err)
		return
	}
	for _, s := range all {
		have[s.ID] = s
	}
	pol := map[string]string{}
	for _, p := range (watchers.Policies{Paths: a.s.gpaths}).List() {
		pol[p.ID] = p.Name
	}
	out := RegistryItemsView{SignedBy: by, ExpiresAt: ix.ExpiresAt, Items: []RegistryItemView{}, Withdrawn: []WithdrawnSkillView{}}
	for _, it := range ix.Newest() {
		out.Items = append(out.Items, registryItemOut(it, have, pol))
	}
	gone, err := a.registries().Withdrawn(ctx, name)
	if err != nil {
		a.registryErr(w, r, err)
		return
	}
	for id, why := range gone {
		out.Withdrawn = append(out.Withdrawn, WithdrawnSkillView{ID: id, Reason: why})
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /skill-registries/{registry_name}/items/{item_kind}/{item_id}
func (a *automationAPI) hReviewRegistryItem(w http.ResponseWriter, r *http.Request) {
	rv, err := a.registries().Review(r.Context(), registry.Pick{Registry: r.PathValue("registry_name"), Kind: r.PathValue("item_kind"), ID: r.PathValue("item_id"), Version: r.URL.Query().Get("version")})
	if err != nil {
		a.registryErr(w, r, err)
		return
	}
	v := RegistryReviewView{Item: registryItemOut(rv.Item, nil, nil), SignedBy: rv.SignedBy, Text: rv.Text, Scripts: nonNilStrings(rv.Scripts), NewTools: nonNilStrings(rv.NewTools), Changes: []RegistryFileChange{}}
	v.Item.Installed, v.Item.UpToDate, v.Item.Blocked = rv.Installed, rv.Same, rv.Blocked
	for _, c := range rv.Changes {
		v.Changes = append(v.Changes, RegistryFileChange{Path: c.Path, State: c.State})
	}
	writeJSON(w, http.StatusOK, v)
}

// POST /skill-registries/{registry_name}/install
func (a *automationAPI) hInstallRegistryItem(w http.ResponseWriter, r *http.Request) {
	var b RegistryInstallBody
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if strings.TrimSpace(b.Digest) == "" {
		writeProblem(w, r, invalidField("digest", "Look at the content first and send the digest you saw."))
		return
	}
	name := r.PathValue("registry_name")
	got, err := a.registries().Install(r.Context(), registry.Pick{Registry: name, Kind: b.Kind, ID: b.ID, Version: b.Version, Digest: b.Digest}, a.s.o.Actor)
	switch {
	case errors.Is(err, skills.ErrExists), errors.Is(err, skills.ErrBuiltin):
		writeProblem(w, r, problemf("conflict", "%s", upperFirst(redact.String(err.Error()))+"."))
		return
	case err != nil:
		a.registryErr(w, r, err)
		return
	}
	a.s.audit(r, "skills.registry.install", "Installed "+got.Item.Name+" "+got.Item.Version+" from "+name, map[string]any{"kind": got.Item.Kind, "id": got.Item.ID, "digest": got.Item.Digest, "signed_by": got.SignedBy})
	v := RegistryInstalledView{Item: registryItemOut(got.Item, nil, nil), SignedBy: got.SignedBy}
	v.Item.Installed, v.Item.UpToDate = got.Item.Version, true
	if got.Skill != nil {
		s := skillOut(*got.Skill)
		v.Skill = &s
	}
	writeJSON(w, http.StatusCreated, v)
}
