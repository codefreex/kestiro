// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/shield"
)

// Types and handlers of docs/api/fragments/protection.openapi.yaml: the
// protection layers and the apps with a library inside (IRD-005, MON-003).

// ProtectionLayerList is GET /protection/layers.
type ProtectionLayerList struct {
	Items []protection.Layer `json:"items"`
}

// SetProtectionLayerRequest changes one layer. Fields left out stay as set.
type SetProtectionLayerRequest struct {
	Mode       string `json:"mode,omitempty"`
	WhenAway   string `json:"when_away,omitempty"`
	Reason     string `json:"reason,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// ProtectedApp is a connected app, or a source of logs.
type ProtectedApp struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Mode      string     `json:"mode,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy string     `json:"created_by,omitempty"`
	Running   bool       `json:"running"`
	SeenAt    *time.Time `json:"seen_at,omitempty"`
	Library   string     `json:"library,omitempty"`
	Program   string     `json:"program,omitempty"`
	Requests  int64      `json:"requests"`
	Calls     int64      `json:"calls"`
	Blocked   int64      `json:"blocked"`
	// MicrosPerRequest is what the checks cost, measured in the app.
	MicrosPerRequest float64 `json:"micros_per_request"`
}

// ProtectedAppList is GET /protection/apps.
type ProtectedAppList struct {
	Items  []ProtectedApp     `json:"items"`
	Setups []protection.Setup `json:"setups"`
}

// AddProtectedAppRequest connects an app or a log source.
type AddProtectedAppRequest struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Language string `json:"language,omitempty"`
}

// AddedProtectedApp holds the key of a new app. It is shown once.
type AddedProtectedApp struct {
	App   ProtectedApp      `json:"app"`
	URL   string            `json:"url"`
	Key   string            `json:"key"`
	Setup *protection.Setup `json:"setup,omitempty"`
}

// SetProtectedAppRequest sets the mode of one app; "" follows the layer.
type SetProtectedAppRequest struct {
	Mode       string `json:"mode"`
	Reason     string `json:"reason,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// CallMode is the mode of one kind of dangerous call.
type CallMode struct {
	Call  string `json:"call"`
	Label string `json:"label"`
	Mode  string `json:"mode"` // "" when it follows the layer
}

// RouteProtection is what is set for one route.
type RouteProtection struct {
	Path   string     `json:"path"`
	Method string     `json:"method,omitempty"`
	Mode   string     `json:"mode"`
	Calls  []CallMode `json:"calls"`
}

// ProtectionModes is GET /protection/modes.
type ProtectionModes struct {
	Mode   string            `json:"mode"`
	Calls  []CallMode        `json:"calls"`
	Routes []RouteProtection `json:"routes"`
}

// SetProtectionModeRequest sets one mode: of a route, of a kind of call, or
// of a kind of call on a route. An empty mode takes the setting away.
type SetProtectionModeRequest struct {
	Path       string `json:"path,omitempty"`
	Method     string `json:"method,omitempty"`
	Call       string `json:"call,omitempty"`
	Mode       string `json:"mode"`
	Reason     string `json:"reason,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// mountProtection registers the routes (w2-runtime).
func (s *Server) mountProtection(mux *http.ServeMux) {
	const v = "/api/v1/protection"
	person := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(f)) }
	mux.HandleFunc("GET "+v+"/layers", s.hProtectionLayers)
	mux.HandleFunc("GET "+v+"/apps", s.hProtectedApps)
	mux.HandleFunc("GET "+v+"/modes", s.hProtectionModes)
	person("PUT "+v+"/layers/{layer}", s.hSetProtectionLayer)
	person("PUT "+v+"/modes", s.hSetProtectionMode)
	person("POST "+v+"/apps", s.hAddProtectedApp)
	person("PATCH "+v+"/apps/{app_id}", s.hSetProtectedApp)
	person("POST "+v+"/apps/{app_id}/remove", s.hRemoveProtectedApp)
}

func (s *Server) protection() protection.Store {
	return protection.Store{DB: s.o.DB.DB, Home: s.o.Home, Actor: s.o.Actor}
}

func (s *Server) hProtectionLayers(w http.ResponseWriter, r *http.Request) {
	ls, err := s.protection().Layers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ProtectionLayerList{Items: ls})
}

// lowers makes sure that a person, on their own device, wants less
// protection, and says why. An agent that reached the console cannot switch
// off what holds it.
func (s *Server) lowers(w http.ResponseWriter, r *http.Request, what, reason, approvalID string, now ...any) bool {
	if len([]rune(strings.TrimSpace(reason))) < 4 {
		p := problemf("reason_required", "This protects less than before. Say why, in at least 4 characters.")
		p.Errors = []FieldError{{Field: "reason", Message: "Give a reason of at least 4 characters."}}
		writeProblem(w, r, p)
		return false
	}
	return s.confirmed(w, r, approvals.Request{Kind: "protection_lower", What: what, Target: "Protection",
		Digest: approvals.ActionDigest(append([]any{"protection_lower", what}, now...)...)}, approvalID)
}

func (s *Server) hSetProtectionLayer(w http.ResponseWriter, r *http.Request) {
	var body SetProtectionLayerRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	id := shield.Layer(r.PathValue("layer"))
	info, ok := id.Info()
	if !ok {
		writeProblem(w, r, problemf("not_found", "There is no such protection layer."))
		return
	}
	ls, err := s.protection().Layers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var cur protection.Layer
	for _, l := range ls {
		if l.ID == id {
			cur = l
		}
	}
	mode := shield.Mode(body.Mode)
	next := shield.Policy{}
	if err := shield.SetLayer(&next, id, mode, body.WhenAway); err != nil {
		writeProblem(w, r, invalidField(map[bool]string{true: "when_away", false: "mode"}[body.WhenAway != "" && mode == ""], strings.ToUpper(err.Error()[:1])+err.Error()[1:]+"."))
		return
	}
	var changes []string
	if mode != "" && mode != cur.Mode {
		changes = append(changes, mode.Label())
	}
	if body.WhenAway != "" && body.WhenAway != cur.WhenAway {
		changes = append(changes, "when Kestiro is away: "+shield.AwayLabel(body.WhenAway))
	}
	if len(changes) > 0 {
		what := fmt.Sprintf("Set %q to %s", info.Name, strings.Join(changes, ", "))
		if mode != "" && mode.Weaker(cur.Mode) || body.WhenAway != "" && shield.AwayWeaker(body.WhenAway, cur.WhenAway) {
			if !s.lowers(w, r, what, body.Reason, body.ApprovalID, cur.Mode, cur.WhenAway) {
				return
			}
		}
		if err := s.protection().SetLayer(r.Context(), id, mode, body.WhenAway); err != nil {
			s.fail(w, r, err)
			return
		}
		s.protectionChanged(r, what, body.Reason)
	}
	ls, err = s.protection().Layers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, l := range ls {
		if l.ID == id {
			writeJSON(w, http.StatusOK, l)
		}
	}
}

func (s *Server) protectionChanged(r *http.Request, what, reason string) {
	s.audit(r, "protection.changed", what, map[string]any{"reason": reason})
	s.bus.Publish(RuntimeEvent{Source: "system", Kind: "protection.changed", ActorKind: "human", ActorName: s.o.Actor, Title: what, Summary: reason})
}

func protectedApp(a protection.App) ProtectedApp {
	n := func(k string) float64 { f, _ := a.Stats[k].(float64); return f }
	return ProtectedApp{ID: a.ID, Name: a.Name, Kind: a.Kind, Mode: string(a.Mode), CreatedAt: a.CreatedAt, CreatedBy: a.CreatedBy,
		Running: a.Running, SeenAt: a.SeenAt, Library: a.Library, Program: a.Program,
		Requests: int64(n("requests")), Calls: int64(n("calls")), Blocked: int64(n("blocked")), MicrosPerRequest: n("micros_per_request")}
}

func (s *Server) hProtectedApps(w http.ResponseWriter, r *http.Request) {
	list, err := s.protection().Apps(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := ProtectedAppList{Items: []ProtectedApp{}, Setups: protection.Setups}
	for _, a := range list {
		out.Items = append(out.Items, protectedApp(a))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) hAddProtectedApp(w http.ResponseWriter, r *http.Request) {
	var body AddProtectedAppRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	ps, st := s.protection(), &shield.AppStore{DB: s.o.DB.DB}
	out := AddedProtectedApp{URL: "http://" + protection.ReceiverAddr}
	var a shield.App
	var err error
	switch body.Kind {
	case shield.KindApp:
		if body.Language != "" {
			setup, ok := protection.SetupFor(body.Language)
			if !ok {
				writeProblem(w, r, invalidField("language", "There is no library for this language yet. Put the proxy in front of that app instead."))
				return
			}
			out.Setup = &setup
		}
		key, kerr := ps.SettingsKey()
		if kerr != nil {
			s.fail(w, r, kerr)
			return
		}
		a, out.Key, err = st.Add(r.Context(), body.Name, ps.Actor, shield.PublicKey(key))
	case shield.KindLogs:
		a, out.Key, err = st.AddLogs(r.Context(), body.Name, ps.Actor)
	default:
		writeProblem(w, r, invalidField("kind", "Kind must be app or logs."))
		return
	}
	if err != nil {
		writeProblem(w, r, invalidField("name", strings.ToUpper(err.Error()[:1])+err.Error()[1:]+"."))
		return
	}
	out.App = protectedApp(protection.App{App: a})
	s.protectionChanged(r, "Connected "+a.Name, "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) findProtectedApp(ctx context.Context, id string) (ProtectedApp, error) {
	list, err := s.protection().Apps(ctx)
	if err != nil {
		return ProtectedApp{}, err
	}
	for _, a := range list {
		if a.ID == id {
			return protectedApp(a), nil
		}
	}
	return ProtectedApp{}, shield.ErrNoApp
}

func (s *Server) failApp(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, shield.ErrNoApp) {
		writeProblem(w, r, problemf("not_found", "There is no such connected app."))
		return
	}
	s.fail(w, r, err)
}

func (s *Server) hSetProtectedApp(w http.ResponseWriter, r *http.Request) {
	var body SetProtectedAppRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	a, err := s.findProtectedApp(r.Context(), r.PathValue("app_id"))
	if err != nil {
		s.failApp(w, r, err)
		return
	}
	if a.Kind != shield.KindApp {
		writeProblem(w, r, problemf("conflict", "A log source has no mode. Its records are only read."))
		return
	}
	mode := shield.Mode(body.Mode)
	if mode != "" {
		if mode, err = shield.ParseMode(body.Mode); err != nil {
			writeProblem(w, r, invalidField("mode", "Mode must be monitor, block or off, or empty to follow the layer."))
			return
		}
	}
	if string(mode) != a.Mode {
		layer, err := s.appLayerMode(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		or := func(m shield.Mode) shield.Mode {
			if m == "" {
				return layer
			}
			return m
		}
		what := "Set " + a.Name + " to " + mode.Label()
		if mode == "" {
			what = "Let " + a.Name + " follow the layer again"
		}
		if or(mode).Weaker(or(shield.Mode(a.Mode))) && !s.lowers(w, r, what, body.Reason, body.ApprovalID, a.ID, a.Mode) {
			return
		}
		if _, err := (&shield.AppStore{DB: s.o.DB.DB}).SetMode(r.Context(), a.ID, mode); err != nil {
			s.failApp(w, r, err)
			return
		}
		s.protectionChanged(r, what, body.Reason)
	}
	if a, err = s.findProtectedApp(r.Context(), a.ID); err != nil {
		s.failApp(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) appLayerMode(ctx context.Context) (shield.Mode, error) {
	p, err := (&shield.PolicyStore{DB: s.o.DB.DB}).Load(ctx)
	if err != nil {
		return "", err
	}
	return p.LayerSetting(shield.LayerApp).Mode, nil
}

// hRemoveProtectedApp takes an app's key away. The app goes on with its
// last settings, so this does not lower its protection.
func (s *Server) hRemoveProtectedApp(w http.ResponseWriter, r *http.Request) {
	a, err := s.findProtectedApp(r.Context(), r.PathValue("app_id"))
	if err != nil {
		s.failApp(w, r, err)
		return
	}
	if _, err := (&shield.AppStore{DB: s.o.DB.DB}).Revoke(r.Context(), a.ID, s.o.Actor); err != nil {
		s.failApp(w, r, err)
		return
	}
	s.protectionChanged(r, "Disconnected "+a.Name, "")
	a.Running = false
	writeJSON(w, http.StatusOK, a)
}

func callModes(set map[string]shield.Mode) []CallMode {
	out := []CallMode{}
	for _, k := range shield.CallKinds {
		out = append(out, CallMode{Call: k, Label: shield.CallLabel(k), Mode: string(set[k])})
	}
	return out
}

func (s *Server) protectionModes(ctx context.Context) (ProtectionModes, error) {
	p, err := (&shield.PolicyStore{DB: s.o.DB.DB}).Load(ctx)
	if err != nil {
		return ProtectionModes{}, err
	}
	out := ProtectionModes{Mode: string(p.LayerSetting(shield.LayerApp).Mode), Calls: callModes(p.Calls), Routes: []RouteProtection{}}
	for _, rt := range p.Routes {
		out.Routes = append(out.Routes, RouteProtection{Path: rt.Path, Method: rt.Method, Mode: string(rt.Mode), Calls: callModes(rt.Calls)})
	}
	sort.SliceStable(out.Routes, func(i, j int) bool { return out.Routes[i].Path < out.Routes[j].Path })
	return out, nil
}

func (s *Server) hProtectionModes(w http.ResponseWriter, r *http.Request) {
	out, err := s.protectionModes(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) hSetProtectionMode(w http.ResponseWriter, r *http.Request) {
	var body SetProtectionModeRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	body.Path, body.Method = strings.TrimSpace(body.Path), strings.ToUpper(strings.TrimSpace(body.Method))
	if body.Path == "" && body.Call == "" {
		writeProblem(w, r, invalidField("path", "Say which route or which kind of call this is for."))
		return
	}
	if body.Path != "" && !strings.HasPrefix(body.Path, "/") {
		writeProblem(w, r, invalidField("path", "A route starts with /, for example /api/orders."))
		return
	}
	if body.Method != "" && body.Path == "" {
		writeProblem(w, r, invalidField("method", "A method needs a route."))
		return
	}
	mode := shield.Mode("")
	if body.Mode != "" {
		var err error
		if mode, err = shield.ParseMode(body.Mode); err != nil {
			writeProblem(w, r, invalidField("mode", "Mode must be monitor, block or off, or empty to take the setting away."))
			return
		}
	}
	what := "requests"
	if body.Call != "" {
		k, err := shield.ParseCallKind(body.Call)
		if err != nil {
			writeProblem(w, r, invalidField("call", "This is not a kind of call Kestiro watches."))
			return
		}
		body.Call, what = k, shield.CallLabel(k)
	}
	if body.Path != "" {
		what += " on " + strings.TrimSpace(body.Method+" "+body.Path)
	}
	change := func(p *shield.Policy) error {
		switch {
		case body.Call != "" && mode == "":
			shield.ClearCallMode(p, body.Call, body.Path, body.Method)
		case body.Call != "":
			return shield.SetCallMode(p, body.Call, body.Path, body.Method, mode)
		case mode == "":
			shield.ClearMode(p, body.Path, body.Method)
		default:
			return shield.SetMode(p, body.Path, body.Method, mode)
		}
		return nil
	}
	store := &shield.PolicyStore{DB: s.o.DB.DB}
	cur, err := store.Load(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	next, err := store.Load(r.Context()) // a copy of its own to try the change on
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := change(&next); err != nil {
		writeProblem(w, r, invalidField("mode", err.Error()))
		return
	}
	bases := []shield.Mode{cur.LayerSetting(shield.LayerApp).Mode}
	apps, err := s.protection().Apps(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, a := range apps {
		if a.Mode != "" {
			bases = append(bases, a.Mode)
		}
	}
	title := "Set " + what + " to " + mode.Label()
	if mode == "" {
		title = "Take away the setting for " + what
	}
	if cur.Weakens(&next, bases...) && !s.lowers(w, r, title, body.Reason, body.ApprovalID, cur.Version) {
		return
	}
	if _, err := store.Update(r.Context(), s.o.Actor, change); err != nil {
		writeProblem(w, r, invalidField("mode", err.Error()))
		return
	}
	s.protectionChanged(r, title, body.Reason)
	s.hProtectionModes(w, r)
}
