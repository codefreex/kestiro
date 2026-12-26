// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
)

func (s *Server) toAsset(a assets.Asset) Asset {
	mid, _ := assets.MachineID()
	out := Asset{ID: a.ID, Kind: string(a.Kind), Value: a.Value, Env: string(a.Env), Status: string(a.StatusAt(s.now(), mid)),
		ProofMethod: string(a.ProofMethod), ProofRecord: a.ProofRecord(), VerifiedAt: timePtr(a.VerifiedAt), LastCheckedAt: timePtr(a.LastCheckedAt),
		LastError: a.LastError, CreatedAt: a.CreatedAt.UTC()}
	if exp := a.ExpiresAt(); !exp.IsZero() {
		out.ExpiresAt = timePtr(exp)
	}
	if a.Host != "" && (a.Kind == assets.KindDomain || a.Kind == assets.KindHost || a.Kind == assets.KindURL) {
		out.DNSNames = []string{a.Host, "_kestiro-verify." + a.Host}
	}
	if a.HasNetworkLocation() {
		out.VerifyFilePath = assets.VerifyFilePath
		if us := assets.FileProofURLs(a); len(us) > 0 {
			out.VerifyFileURL = us[0].String()
		}
	}
	return out
}

var validAssetKind = map[string]bool{"domain": true, "host": true, "url": true, "cloud_account": true, "db": true, "store": true, "agent": true}
var validEnv = map[string]bool{"lab": true, "staging": true, "production": true}

// GET /assets
func (s *Server) hListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind, env, st := q.Get("kind"), q.Get("env"), q.Get("status")
	if kind != "" && !validAssetKind[kind] {
		writeProblem(w, r, invalidField("kind", "That is not an asset kind."))
		return
	}
	if env != "" && !validEnv[env] {
		writeProblem(w, r, invalidField("env", "Environments are lab, staging and production."))
		return
	}
	if st != "" && st != "verified" && st != "unverified" && st != "expired" && st != "other_machine" {
		writeProblem(w, r, invalidField("status", "Status must be verified, unverified, expired or other_machine."))
		return
	}
	list, err := s.assets.List(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []Asset{}
	for _, a := range list {
		x := s.toAsset(a)
		if (kind != "" && x.Kind != kind) || (env != "" && x.Env != env) || (st != "" && x.Status != st) {
			continue
		}
		out = append(out, x)
	}
	listPage(w, r, out, true)
}

// POST /assets
func (s *Server) hAddAsset(w http.ResponseWriter, r *http.Request) {
	var body AddAssetRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	var errs []FieldError
	if !validAssetKind[body.Kind] {
		errs = append(errs, FieldError{Field: "kind", Message: "Choose what kind of target this is."})
	}
	if strings.TrimSpace(body.Value) == "" {
		errs = append(errs, FieldError{Field: "value", Message: "Enter the domain, host, address or name."})
	}
	if !validEnv[body.Env] {
		errs = append(errs, FieldError{Field: "env", Message: "Choose lab, staging or production."})
	}
	if len(errs) > 0 {
		p := problemf("invalid", "Some values need attention.")
		p.Errors = errs
		writeProblem(w, r, p)
		return
	}
	list, err := s.assets.List(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	a, err := s.assets.Add(r.Context(), assets.AddRequest{Target: strings.TrimSpace(body.Value), Kind: assets.Kind(body.Kind), Env: assets.Env(body.Env)})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			s.fail(w, r, err)
			return
		}
		writeProblem(w, r, invalidField("value", err.Error()))
		return
	}
	for _, old := range list {
		if old.ID == a.ID {
			writeProblem(w, r, problemf("conflict", "This target is already registered."))
			return
		}
	}
	s.audit(r, "asset.added", "Registered "+a.Value, map[string]any{"env": body.Env, "kind": body.Kind})
	s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "asset.changed", ActorKind: "human", ActorName: s.o.Actor, Title: "Registered " + a.Value + " (not verified yet)",
		Subject: &SubjectRef{Type: "asset", ID: a.ID, Label: a.Value}})
	writeJSON(w, http.StatusCreated, s.toAsset(a))
}

// GET /assets/{asset_id}
func (s *Server) hGetAsset(w http.ResponseWriter, r *http.Request) {
	a, err := s.assets.Get(r.Context(), r.PathValue("asset_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.toAsset(a))
}

// DELETE /assets/{asset_id}
func (s *Server) hRemoveAsset(w http.ResponseWriter, r *http.Request) {
	a, err := s.assets.Remove(r.Context(), r.PathValue("asset_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "asset.removed", "Removed "+a.Value, nil)
	s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "asset.changed", ActorKind: "human", ActorName: s.o.Actor, Title: "Removed " + a.Value + "; Kestiro no longer tests it",
		Subject: &SubjectRef{Type: "asset", ID: a.ID, Label: a.Value}})
	w.WriteHeader(http.StatusNoContent)
}

// POST /assets/{asset_id}/verify
func (s *Server) hVerifyAsset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Method string `json:"method"`
	}
	if p := decode(r, &body, true); p != nil {
		writeProblem(w, r, p)
		return
	}
	m := assets.MethodAuto
	if body.Method != "" {
		pm, err := assets.ParseMethod(body.Method)
		if err != nil {
			writeProblem(w, r, invalidField("method", "Method must be auto, dns, file or cloud."))
			return
		}
		m = pm
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	res, err := s.assets.Verify(ctx, r.PathValue("asset_id"), m)
	var ee *core.ExitError
	if err != nil && errors.As(err, &ee) && ee.Code == core.ExitRefused && res.Asset.ID != "" {
		// Not proven (or not provable from here): still an answer, not an error.
		msg := plainJobError(ee.Err)
		found := false
		for _, p := range res.Problems {
			if strings.Contains(msg, p) { // the message repeats the reasons
				found = true
			}
		}
		if !found {
			res.Problems = append(res.Problems, msg)
		}
		res.Verified, err = false, nil
	}
	if err != nil {
		var p *Problem
		if errors.Is(err, assets.ErrNotFound) || errors.As(err, &p) {
			s.fail(w, r, err)
			return
		}
		writeProblem(w, r, problemf("invalid", "%s", err.Error()))
		return
	}
	out := AssetVerifyResult{Asset: s.toAsset(res.Asset), Verified: res.Verified, Method: res.Method, Tried: res.Tried, Problems: res.Problems, Revoked: res.Revoked}
	if out.Tried == nil {
		out.Tried = []string{}
	}
	s.audit(r, "asset.verify", "Checked ownership of "+res.Asset.Value, map[string]any{"verified": res.Verified})
	title := "Ownership of " + res.Asset.Value + " is not proven yet"
	if res.Verified {
		title = "Ownership of " + res.Asset.Value + " is verified"
	}
	s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "asset.changed", ActorKind: "human", ActorName: s.o.Actor, Title: title,
		Subject: &SubjectRef{Type: "asset", ID: res.Asset.ID, Label: res.Asset.Value}})
	writeJSON(w, http.StatusOK, out)
}
