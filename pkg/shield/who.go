// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
)

// Who did something (MON-007).
const (
	ActorHuman   = "human"
	ActorAgent   = "agent"
	ActorService = "service"
	ActorUnknown = "unknown"
)

// Process is a program on this computer and the programs that started it,
// nearest first.
type Process struct {
	PID     int      `json:"pid"`
	Name    string   `json:"name"`
	User    string   `json:"user,omitempty"`
	Parents []string `json:"parents,omitempty"`
}

// Credential says which credential was used. It never holds the credential.
type Credential struct {
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Subject     string `json:"subject,omitempty"`
}

// Identity is Kestiro's best answer to who made a request, and why it says so.
type Identity struct {
	Kind       string
	AgentID    string
	Basis      string
	Process    *Process
	Credential *Credential
}

func fingerprint(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:12]
}

// CredentialOf reads which credential a request carries.
func CredentialOf(r *http.Request) *Credential {
	if a := r.Header.Get("Authorization"); a != "" {
		kind, v, _ := strings.Cut(a, " ")
		kind, v = strings.ToLower(kind), strings.TrimSpace(v)
		switch kind {
		case "bearer":
			c := &Credential{Kind: kind, Fingerprint: fingerprint(v)}
			if p := strings.Split(v, "."); len(p) == 3 {
				if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[1], "=")); err == nil {
					var claims struct {
						Sub string `json:"sub"`
					}
					if json.Unmarshal(b, &claims) == nil {
						c.Subject = clip(claims.Sub, 100)
					}
				}
			}
			return c
		case "basic":
			if b, err := base64.StdEncoding.DecodeString(v); err == nil {
				user, _, _ := strings.Cut(string(b), ":")
				return &Credential{Kind: kind, Subject: clip(user, 100)}
			}
		}
		return &Credential{Kind: clip(kind, 20), Fingerprint: fingerprint(a)}
	}
	for _, h := range []string{"X-Api-Key", "Api-Key", "X-Auth-Token"} {
		if v := r.Header.Get(h); v != "" {
			return &Credential{Kind: "api_key", Fingerprint: fingerprint(v)}
		}
	}
	for _, c := range r.Cookies() {
		n := strings.ToLower(c.Name)
		if strings.Contains(n, "sess") || strings.Contains(n, "auth") || strings.Contains(n, "token") || n == "sid" || strings.HasSuffix(n, ".sid") {
			return &Credential{Kind: "session", Fingerprint: fingerprint(c.Value)}
		}
	}
	return nil
}

// aiVisitors are the names AI companies give their automatic visitors.
var aiVisitors = regexp.MustCompile(`(?i)\b(GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-User|Claude-SearchBot|anthropic-ai|PerplexityBot|Perplexity-User|Google-Extended|GoogleAgent-Mariner|Gemini-Deep-Research|MistralAI-User|Meta-ExternalAgent|Meta-ExternalFetcher|Bytespider|CCBot|cohere-ai|DuckAssistBot|YouBot|Amazonbot|NovaAct|Devin|Manus-User)\b`)

// programs are libraries and tools that no person types with.
var programs = regexp.MustCompile(`(?i)^(python-|python/|aiohttp|httpx|go-http-client|okhttp|java/|apache-httpclient|node|undici|axios|got |curl|wget|ruby|faraday|guzzle|php|postmanruntime|dart|reqwest|libwww|kube-probe|prometheus)`)

// agentPrograms maps a program to the agent it belongs to.
var agentPrograms = map[string]string{
	"claude": "claude-code", "claude-code": "claude-code", "codex": "codex", "cursor-agent": "cursor", "gemini": "gemini-cli", "gemini-cli": "gemini-cli",
	"copilot": "copilot-cli", "opencode": "opencode", "aider": "aider", "goose": "goose", "windsurf": "windsurf", "amp": "amp", "qwen": "qwen-code", "crush": "crush", "droid": "droid",
}

var browsers = toSet("chrome", "msedge", "firefox", "safari", "brave", "opera", "vivaldi", "arc", "chromium", "google chrome", "microsoft edge", "com.apple.webkit.networking")

func programName(s string) string {
	s = strings.ToLower(filepath.Base(strings.ReplaceAll(s, `\`, "/")))
	return strings.TrimSuffix(s, ".exe")
}

// AgentOf names the agent that a process belongs to, looking at the process
// itself and at everything that started it.
func (p *Process) AgentOf() string {
	if p == nil {
		return ""
	}
	for _, n := range append([]string{p.Name}, p.Parents...) {
		if id := agentPrograms[programName(n)]; id != "" {
			return id
		}
	}
	return ""
}

func (p *Process) browser() bool { return p != nil && browsers[programName(p.Name)] }

// identify decides from what is known. The order matters: what Kestiro saw
// itself comes before what a request says about itself.
func identify(claimed, userAgent string, fromBrowser bool, proc *Process, cred *Credential) Identity {
	id := Identity{Kind: ActorUnknown, Basis: "Nothing in the request says who made it.", Process: proc, Credential: cred}
	name := func(agent string) string {
		if agents.Known(agent) {
			return agents.Name(agent)
		}
		return agent
	}
	switch agent := proc.AgentOf(); {
	case claimed != "":
		id.Kind, id.AgentID, id.Basis = ActorAgent, claimed, "The request carried the agent's ID."
	case agent != "":
		id.Kind, id.AgentID, id.Basis = ActorAgent, agent, "The request came from a program that "+name(agent)+" started."
	case aiVisitors.MatchString(userAgent):
		id.Kind, id.AgentID = ActorAgent, aiVisitors.FindString(userAgent)
		id.Basis = "The visitor calls itself " + id.AgentID + "."
	case proc.browser():
		id.Kind, id.Basis = ActorHuman, "The request came from a browser on this computer."
	case fromBrowser && cred != nil && cred.Kind == "session":
		id.Kind, id.Basis = ActorHuman, "The request came from a browser with a signed-in session."
	case fromBrowser:
		id.Kind, id.Basis = ActorHuman, "The request looks like it came from a browser."
	case programs.MatchString(userAgent) || cred != nil && cred.Kind == "api_key":
		id.Kind, id.Basis = ActorService, "The request came from a program, not from a browser."
	}
	return id
}

// Identify says who made a request to the proxy. The agent ID a request
// claims counts only when it comes from this computer.
func Identify(r *http.Request, client string) Identity {
	claimed := ""
	var proc *Process
	if remote := hostOnly(r.RemoteAddr); isLocal(remote) && isLocal(client) {
		claimed = clip(strings.TrimSpace(r.Header.Get(AgentHeader)), 100)
		proc = callers.of(r)
	}
	// Sec-Fetch headers cannot be set by a script inside a browser, and
	// other programs do not send them unless they pretend to be one.
	browser := strings.HasPrefix(r.UserAgent(), "Mozilla/") && r.Header.Get("Sec-Fetch-Mode") != ""
	return identify(claimed, r.UserAgent(), browser, proc, CredentialOf(r))
}

// apply writes the identity into an event.
func (id Identity) apply(e *Event) {
	e.ActorKind, e.AgentID = id.Kind, id.AgentID
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	e.Detail["who_basis"] = id.Basis
	if p := id.Process; p != nil {
		e.Detail["process_id"], e.Detail["program"] = p.PID, p.Name
		if p.User != "" {
			e.Detail["process_user"] = p.User
		}
		if len(p.Parents) > 0 {
			e.Detail["started_by"] = p.Parents
		}
	}
	if c := id.Credential; c != nil {
		for k, v := range map[string]string{"credential_kind": c.Kind, "credential_fingerprint": c.Fingerprint, "credential_subject": account(c.Subject)} {
			if v != "" {
				e.Detail[k] = v
			}
		}
	}
}

// callerCache finds the local program behind a connection. A lookup walks
// the system's connection list, so it runs for recorded events only, and a
// flood cannot make it run more than 50 times a second.
type callerCache struct {
	mu    sync.Mutex
	known map[string]callerEntry
	tick  int64
	used  int
}

type callerEntry struct {
	p  *Process
	at time.Time
}

var callers = &callerCache{known: map[string]callerEntry{}}

func (c *callerCache) of(r *http.Request) *Process {
	_, port, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil
	}
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.known[r.RemoteAddr]; ok && now.Sub(e.at) < 5*time.Second {
		c.mu.Unlock()
		return e.p
	}
	if s := now.Unix(); s != c.tick {
		c.tick, c.used = s, 0
		if len(c.known) > 1000 {
			c.known = map[string]callerEntry{}
		}
	}
	c.used++
	over := c.used > 50
	c.mu.Unlock()
	if over {
		return nil
	}
	p := processOfPort(uint16(n))
	c.mu.Lock()
	c.known[r.RemoteAddr] = callerEntry{p: p, at: now}
	c.mu.Unlock()
	return p
}

// lineage follows parents until the first process, a loop or eight steps.
func lineage(pid int, parent func(pid int) (ppid int, name string, ok bool)) (string, []string) {
	_, name, ok := parent(pid)
	if !ok {
		return "", nil
	}
	var up []string
	seen := map[int]bool{pid: true}
	for len(up) < 8 {
		pp, _, ok := parent(pid)
		if !ok || pp <= 0 || seen[pp] {
			break
		}
		_, n, ok := parent(pp)
		if !ok {
			break
		}
		up, pid = append(up, n), pp
		seen[pp] = true
	}
	return name, up
}

// scriptOf gives the script a runtime runs, because an agent written in
// JavaScript or Python shows up as node or python.
func scriptOf(runtime string, args []string) string {
	if runtime != "node" && runtime != "bun" && !strings.HasPrefix(runtime, "python") {
		return runtime
	}
	for _, a := range args[min(1, len(args)):] {
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		a = strings.ReplaceAll(a, `\`, "/")
		for _, part := range []string{filepath.Base(a), filepath.Base(filepath.Dir(a)), filepath.Base(filepath.Dir(filepath.Dir(a)))} {
			n := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(part, ".js"), ".mjs"), ".py")
			if agentPrograms[n] != "" {
				return n
			}
		}
		break
	}
	return runtime
}

// account shows enough of an e-mail address to recognise the person, and no
// more: events are kept, exported and sent to alert channels.
func account(s string) string {
	name, domain, ok := strings.Cut(s, "@")
	if !ok {
		return s
	}
	r := []rune(name)
	return string(r[:min(2, len(r))]) + "\u2022\u2022\u2022@" + domain
}
