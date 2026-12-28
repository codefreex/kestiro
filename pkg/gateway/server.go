// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Server is the gateway's HTTP front: the decide API for SDKs and
// reporting proxies, Streamable HTTP MCP servers under /mcp/{name}, plain
// HTTP APIs under /http/{name}/..., and (for guard run) MCP servers under
// /run/{secret}/mcp/{name}, where the unguessable path stands in for the
// agent's credential because agents cannot add headers to config URLs.
type Server struct {
	GW   *Gateway
	Auth Authenticator
	MCP  map[string]*MCPUpstream
	HTTP map[string]*HTTPUpstream
	// RunSecret and RunIdentity enable the /run/{secret}/ paths.
	RunSecret   string
	RunIdentity Identity
	Client      *http.Client
	Logf        func(format string, args ...any)

	mcp map[string]*MCPHandler
}

// Handler builds the routes.
func (s *Server) Handler() http.Handler {
	s.mcp = map[string]*MCPHandler{}
	for name, up := range s.MCP {
		s.mcp[name] = &MCPHandler{Backend: s.GW, Up: up, Client: s.Client, Logf: s.Logf}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.health)
	mux.Handle("POST /v1/sessions", s.auth(http.HandlerFunc(s.sessions)))
	mux.Handle("POST /v1/decide", s.auth(http.HandlerFunc(s.decide)))
	mux.Handle("POST /v1/calls/{id}/result", s.auth(http.HandlerFunc(s.result)))
	mux.Handle("POST /v1/tools", s.auth(http.HandlerFunc(s.tools)))
	mux.Handle("GET /v1/events", s.auth(http.HandlerFunc(s.events)))
	mux.Handle("/mcp/{name}", s.auth(http.HandlerFunc(s.mcpRoute)))
	mux.Handle("/http/{name}/{rest...}", s.auth(http.HandlerFunc(s.httpRoute)))
	mux.HandleFunc("/run/{secret}/mcp/{name}", s.runRoute)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, http.StatusNotFound, "Not found", "This address is not part of the Kestiro gateway.", "not_found")
	})
	return mux
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret, viaAuth := credential(r)
		if secret == "" || s.Auth == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="kestiro-guard"`)
			writeProblem(w, http.StatusUnauthorized, "Access token needed",
				"Send the agent's access token in the Kestiro-Agent-Token header or as a bearer token. Create one with: kestiro guard tokens create --agent <name>", "unauthorized")
			return
		}
		id, ok := s.Auth.Authenticate(r.Context(), secret)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="kestiro-guard", error="invalid_token"`)
			writeProblem(w, http.StatusUnauthorized, "Access token not accepted", "The access token is unknown, has ended or was revoked.", "unauthorized")
			return
		}
		ctx := WithIdentity(r.Context(), id)
		if viaAuth {
			ctx = context.WithValue(ctx, usedAuthHeaderKey, true)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	mode := policy.Monitor
	if s.GW.Enforcing() {
		mode = policy.Enforce
	}
	writeJSON(w, http.StatusOK, HealthResponse{OK: true, Mode: string(mode)})
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	sess, err := s.GW.StartSession(r.Context(), id)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Could not start a session", err.Error(), "internal")
		return
	}
	writeJSON(w, http.StatusCreated, SessionResponse{SessionID: sess.ID, Agent: id.Agent, Team: id.Team})
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		writeProblem(w, http.StatusBadRequest, "The request is not valid JSON", err.Error(), "bad_request")
		return false
	}
	return true
}

// CallRequestOf turns a decide request into a call for identity id.
func CallRequestOf(id Identity, d DecideRequest) (CallRequest, error) {
	args, err := decodeArgs(d.Args)
	if err != nil {
		return CallRequest{}, err
	}
	if id.User == "" {
		id.User = strings.TrimSpace(d.User)
	}
	req := CallRequest{Identity: id, SessionID: d.SessionID, Server: d.Server, Tool: d.Tool, Kind: d.Kind, Args: args, CanMask: d.CanMask,
		RawArgs: d.Args, DefinitionHash: d.DefinitionHash, Command: d.Command, Path: d.Path, Recipients: d.Recipients,
		Money: d.Money, CostUSD: d.CostUSD, SQL: d.SQL, ApprovalID: d.ApprovalID}
	if d.WaitSeconds != nil {
		w := time.Duration(*d.WaitSeconds * float64(time.Second))
		if w < 0 {
			w = 0
		}
		if w > 10*time.Minute {
			w = 10 * time.Minute
		}
		req.Wait = &w
	}
	return req, nil
}

func (s *Server) apiError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnknownSession), errors.Is(err, ErrUnknownCall):
		writeProblem(w, http.StatusNotFound, "Not found", err.Error(), "not_found")
	case errors.Is(err, ErrCallCompleted), errors.Is(err, approvals.ErrConsumed), errors.Is(err, approvals.ErrDigestMismatch):
		writeProblem(w, http.StatusConflict, "Conflict", err.Error(), "conflict")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeProblem(w, http.StatusGatewayTimeout, "Timed out", "The request ended before Kestiro finished.", "timeout")
	default:
		writeProblem(w, http.StatusInternalServerError, "Kestiro could not check this call", err.Error(), "internal")
	}
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	var d DecideRequest
	if !decodeBody(w, r, &d) {
		return
	}
	if strings.TrimSpace(d.Tool) == "" {
		writeProblem(w, http.StatusBadRequest, "Tool name needed", "Say which tool the agent wants to call.", "bad_request")
		return
	}
	req, err := CallRequestOf(id, d)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Arguments not readable", err.Error(), "bad_request")
		return
	}
	step, err := s.GW.Begin(r.Context(), req)
	if err != nil && step.Result == nil {
		s.apiError(w, err)
		return
	}
	if step.Forward {
		resp := DecideResponse{Status: StatusForward, CallID: step.CallID, SessionID: step.SessionID}
		if step.Args != nil {
			resp.Args, _ = json.Marshal(step.Args)
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	writeJSON(w, http.StatusOK, ResponseOf(*step.Result))
}

func (s *Server) result(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	var rr ResultRequest
	if !decodeBody(w, r, &rr) {
		return
	}
	res, err := s.GW.Complete(r.Context(), id, r.PathValue("id"), rr.Result, rr.Error)
	if err != nil && res.Status == "" {
		s.apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ResponseOf(res))
}

func (s *Server) tools(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	var tr ToolsRequest
	if !decodeBody(w, r, &tr) {
		return
	}
	if strings.TrimSpace(tr.Server) == "" {
		writeProblem(w, http.StatusBadRequest, "Server name needed", "Say which server offers these tools.", "bad_request")
		return
	}
	tr.Identity = id
	rep, err := s.GW.ToolsListed(r.Context(), tr)
	if err != nil {
		s.apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// events streams kill switch changes that affect the caller.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	ch, unsub := s.GW.rt.Kill.Subscribe()
	defer unsub()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	state := KillEvent{Type: "state", At: time.Now().UTC()}
	if e, ok := s.GW.rt.Kill.Stopped(id.Agent, id.Team); ok {
		state.Stopped, state.Hard, state.Message = true, e.Hard, e.Message()
	}
	send := func(ev KillEvent) bool {
		b, _ := json.Marshal(ev)
		return writeSSE(w, "", "kill", b) == nil
	}
	if !send(state) {
		return
	}
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if _, err := io.WriteString(w, ": keep-alive\n\n"); err != nil {
				return
			}
			flush(w)
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if !id.Affects(ev) {
				continue
			}
			ke := KillEvent{Type: ev.Action, At: time.Now().UTC(), Hard: ev.Entry.Hard}
			if ev.Action == "stop" {
				ke.Stopped, ke.Message = true, ev.Entry.Message()
			} else {
				_, ke.Stopped = s.GW.rt.Kill.Stopped(id.Agent, id.Team)
			}
			if !send(ke) {
				return
			}
		}
	}
}

func (s *Server) mcpRoute(w http.ResponseWriter, r *http.Request) {
	h, ok := s.mcp[r.PathValue("name")]
	if !ok {
		writeProblem(w, http.StatusNotFound, "Unknown server", "No MCP server with this name is set up in the gateway.", "not_found")
		return
	}
	h.ServeHTTP(w, r)
}

func (s *Server) httpRoute(w http.ResponseWriter, r *http.Request) {
	up, ok := s.HTTP[r.PathValue("name")]
	if !ok {
		writeProblem(w, http.StatusNotFound, "Unknown API", "No HTTP API with this name is set up in the gateway.", "not_found")
		return
	}
	(&HTTPToolHandler{Backend: s.GW, Up: up, Client: s.Client, Logf: s.Logf}).ServeHTTP(w, r)
}

func (s *Server) runRoute(w http.ResponseWriter, r *http.Request) {
	if s.RunSecret == "" || subtle.ConstantTimeCompare([]byte(r.PathValue("secret")), []byte(s.RunSecret)) != 1 {
		writeProblem(w, http.StatusNotFound, "Not found", "This address is not part of the Kestiro gateway.", "not_found")
		return
	}
	h, ok := s.mcp[r.PathValue("name")]
	if !ok {
		writeProblem(w, http.StatusNotFound, "Unknown server", "No MCP server with this name is set up in this run.", "not_found")
		return
	}
	h.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), s.RunIdentity)))
}

// IsLoopback reports whether a listen address only accepts connections
// from this machine.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
