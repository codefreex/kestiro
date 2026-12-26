// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Environment variables a guarded agent gets besides EnvURL and EnvToken.
const (
	EnvSession = "KESTIRO_GUARD_SESSION"
	EnvAgent   = "KESTIRO_AGENT"
)

// MCPConfigPlaceholder in an agent argument is replaced by the path of one
// merged, routed MCP config (for agents that take a config path).
const MCPConfigPlaceholder = "{mcp_config}"

// RunOptions configure a guarded agent run (`kestiro guard run`).
type RunOptions struct {
	Gateway  *Gateway
	Identity Identity
	// Exe is the kestiro executable the agent starts stdio proxies with.
	Exe string
	// Configs are the agent's MCP config files. Without the placeholder in
	// Command they are routed in place for the run and restored afterwards.
	Configs []string
	// Command is the agent and its arguments.
	Command []string
	Dir     string
	// Env is added to the agent's environment.
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// JournalDir holds the swap journal and merged configs
	// (~/.kestiro/guard/run).
	JournalDir string
	// Listen is the gateway address (default 127.0.0.1:0, loopback only).
	Listen string
	Logf   func(format string, args ...any)
	// Started is called once the gateway listens and configs are routed,
	// just before the agent starts.
	Started func(RunInfo)
}

// RouteReport is one server entry of one config file.
type RouteReport struct {
	Config string `json:"config"`
	Route
}

// RunInfo describes a run that is about to start the agent.
type RunInfo struct {
	URL       string `json:"url"`
	SessionID string `json:"session_id"`
	// Token is the run's access token (given to the agent; never printed).
	Token        string        `json:"-"`
	Routes       []RouteReport `json:"routes"`
	MergedConfig string        `json:"merged_config,omitempty"`
	// Recovered are files a crashed earlier run left routed.
	Recovered []RestoreResult `json:"recovered,omitempty"`
}

// RunResult is the outcome of a run.
type RunResult struct {
	RunInfo
	ExitCode int             `json:"exit_code"`
	Restored []RestoreResult `json:"restored"`
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// urlMeansSSE reports configs where "url" names the older SSE transport.
func urlMeansSSE(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(p, "/.gemini/")
}

// Run routes the agent's MCP servers through Guard, starts the agent with
// the gateway's address and token in its environment, waits for it to exit
// and puts every config file back. Interrupts (Ctrl+C) go to the agent; the
// run ends when the agent exits, whatever happens to ctx.
func Run(ctx context.Context, o RunOptions) (res RunResult, err error) {
	if o.Gateway == nil {
		return res, errors.New("no gateway")
	}
	if len(o.Command) == 0 {
		return res, errors.New("say which agent to start")
	}
	if o.Identity.Agent == "" {
		return res, errors.New("say which agent this is")
	}
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// The run outlives an interrupt: the agent decides what Ctrl+C means.
	life := context.WithoutCancel(ctx)

	if err := os.MkdirAll(o.JournalDir, 0o700); err != nil {
		return res, fmt.Errorf("create %s: %w", o.JournalDir, err)
	}
	j := &Journal{Dir: o.JournalDir}
	rec, err := j.RecoverStale()
	if err != nil {
		return res, fmt.Errorf("put back configs from an earlier run: %w", err)
	}
	res.Recovered = rec

	listen := o.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	if !IsLoopback(listen) {
		return res, errors.New("guard run only listens on this machine (127.0.0.1)")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return res, fmt.Errorf("start the gateway: %w", err)
	}
	defer ln.Close()
	base := "http://" + ln.Addr().String()
	res.URL = base
	res.Token = NewSecret()
	runSecret := randomHex(24)

	sess, err := o.Gateway.StartSession(life, o.Identity)
	if err != nil {
		return res, err
	}
	o.Gateway.BindSession(o.Identity, sess.ID)
	res.SessionID = sess.ID

	rw := Rewriter{Exe: o.Exe, HTTPBase: base + "/run/" + runSecret + "/mcp/"}
	upstreams := map[string]*MCPUpstream{}
	addRoutes := func(cfg string, routes []Route) {
		for _, r := range routes {
			res.Routes = append(res.Routes, RouteReport{Config: cfg, Route: r})
			if !r.Routed || r.Transport != "http" {
				continue
			}
			u, err := url.Parse(r.URL)
			if err != nil {
				continue
			}
			if prev, ok := upstreams[r.Server]; ok && prev.URL.String() != u.String() {
				logf("guard run: two configs name a server %s with different addresses; the first is used", r.Server)
				continue
			}
			upstreams[r.Server] = &MCPUpstream{Name: r.Server, URL: u}
		}
	}

	merge := false
	for _, a := range o.Command[1:] {
		if strings.Contains(a, MCPConfigPlaceholder) {
			merge = true
		}
	}
	var swapped []*SwapEntry
	restore := func() {
		for i := len(swapped) - 1; i >= 0; i-- {
			r, err := j.Restore(swapped[i])
			if err != nil {
				r = RestoreResult{Path: swapped[i].Path, Problem: err.Error()}
			}
			res.Restored = append(res.Restored, r)
		}
		swapped = nil
	}
	defer restore()

	args := append([]string(nil), o.Command...)
	if merge {
		sources := map[string][]byte{}
		var order []string
		for _, p := range o.Configs {
			b, err := os.ReadFile(p)
			if err != nil {
				res.Routes = append(res.Routes, RouteReport{Config: p, Route: Route{Note: "could not be read"}})
				continue
			}
			sources[p] = b
			order = append(order, p)
		}
		out, routes, merr := rw.Merge(sources, order)
		if merr != nil {
			return res, fmt.Errorf("build the routed MCP config: %w", merr)
		}
		addRoutes("", routes)
		path := filepath.Join(o.JournalDir, fmt.Sprintf("mcp-%d-%s.json", os.Getpid(), randomHex(4)))
		if err := os.WriteFile(path, out, 0o600); err != nil {
			return res, fmt.Errorf("write the routed MCP config: %w", err)
		}
		defer os.Remove(path)
		res.MergedConfig = path
		for i := 1; i < len(args); i++ {
			args[i] = strings.ReplaceAll(args[i], MCPConfigPlaceholder, path)
		}
	} else {
		for _, p := range o.Configs {
			raw, err := os.ReadFile(p)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				res.Routes = append(res.Routes, RouteReport{Config: p, Route: Route{Note: "could not be read"}})
				continue
			}
			rwp := rw
			rwp.URLMeansSSE = urlMeansSSE(p)
			out, routes, err := rwp.Rewrite(raw)
			if err != nil {
				res.Routes = append(res.Routes, RouteReport{Config: p, Route: Route{Note: err.Error()}})
				continue
			}
			addRoutes(p, routes)
			routed := false
			for _, r := range routes {
				routed = routed || r.Routed
			}
			if !routed {
				continue
			}
			e, err := j.Swap(p, out)
			if err != nil {
				return res, fmt.Errorf("route %s: %w", p, err)
			}
			swapped = append(swapped, e)
		}
	}

	srv := &Server{GW: o.Gateway, Auth: StaticAuth{Secret: res.Token, Identity: o.Identity}, MCP: upstreams,
		RunSecret: runSecret, RunIdentity: o.Identity, Logf: o.Logf}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()

	if o.Started != nil {
		o.Started(res.RunInfo)
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = o.Dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = o.Stdin, o.Stdout, o.Stderr
	cmd.Env = append(os.Environ(), EnvURL+"="+base, EnvToken+"="+res.Token, EnvSession+"="+sess.ID, EnvAgent+"="+o.Identity.Agent)
	cmd.Env = append(cmd.Env, o.Env...)
	if err := cmd.Start(); err != nil {
		var ee *exec.Error
		// A full path that does not exist is a plain "no such file" error.
		if errors.As(err, &ee) || errors.Is(err, fs.ErrNotExist) {
			return res, fmt.Errorf("start %s: the program was not found", filepath.Base(args[0]))
		}
		return res, fmt.Errorf("start %s: %w", filepath.Base(args[0]), err)
	}
	err = cmd.Wait()
	res.ExitCode = 0
	if err != nil {
		var xe *exec.ExitError
		if !errors.As(err, &xe) {
			return res, fmt.Errorf("wait for the agent: %w", err)
		}
		res.ExitCode = xe.ExitCode()
	}
	restore()
	return res, nil
}
