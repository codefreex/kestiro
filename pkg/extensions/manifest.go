// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package extensions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/pins"
)

// ManifestFile is the file at the top of every extension folder.
const ManifestFile = "kestiro-extension.json"

// Kinds of extension.
const (
	KindMCPServer = "mcp_server"
	KindToolPack  = "tool_pack"
)

// Manifest describes an extension. It is read, never run.
type Manifest struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Description string   `json:"description,omitempty"`
	Licence     string   `json:"licence,omitempty"`
	Kind        string   `json:"kind"`
	Servers     []Server `json:"mcp_servers"`
	// Tools are the tools the extension says its servers offer. They are
	// what a person approves; the tools a server lists when it runs must
	// match them, hash for hash.
	Tools []Tool `json:"tools"`
	// Credentials are the connector or key names the extension may read.
	Credentials []string `json:"credentials,omitempty"`
	// Network lists the hosts the extension says it talks to.
	Network []string `json:"network,omitempty"`
	Sandbox Sandbox  `json:"sandbox,omitempty"`
}

// Server is one MCP server: a local program (Command) or a remote address
// (URL).
type Server struct {
	Name    string   `json:"name"`
	Command string   `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
	// Env maps environment variables to "credential:<name>" or a fixed
	// value. Nothing else from Kestiro's environment reaches the server.
	Env map[string]string `json:"env,omitempty"`
	URL string            `json:"url,omitempty"`
	// Headers for a remote server; values may be "Bearer {credential:x}".
	Headers map[string]string `json:"headers,omitempty"`
}

// Tool is one tool as declared.
type Tool struct {
	Server      string         `json:"server"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

// Sandbox is what the extension asks for.
type Sandbox struct {
	// Filesystem is none (default) or read_project.
	Filesystem string `json:"filesystem,omitempty"`
}

// Capabilities is the summary a person reads before approving.
type Capabilities struct {
	Servers     []string `json:"servers"`
	Commands    []string `json:"commands"`
	Remote      []string `json:"remote"`
	Credentials []string `json:"credentials"`
	Network     []string `json:"network"`
	Filesystem  string   `json:"filesystem"`
}

var (
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,79}$`)
	keyRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_\-]{0,63}$`)
	toolRe   = regexp.MustCompile(`^[A-Za-z0-9_\-.]{1,64}$`)
	envRe    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	exactVer = regexp.MustCompile(`^(@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*@\d+\.\d+\.\d+([\-+][0-9A-Za-z.\-]+)?$`)
	pyExact  = regexp.MustCompile(`^[A-Za-z0-9][\w.\-]*(\[[\w,\-]+\])?==\d+(\.\d+)*([\-+.]?[0-9A-Za-z]+)*$`)
	credRef  = regexp.MustCompile(`\{credential:([a-z0-9][a-z0-9_\-]{0,63})\}`)
)

// runtimes are the programs a server command may name besides a file in the
// extension folder. Shells are never allowed: they turn arguments into code.
var runtimes = map[string]bool{"node": true, "python": true, "python3": true, "deno": true, "bun": true,
	"npx": true, "uvx": true, "docker": true, "java": true, "dotnet": true}

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "fish": true, "cmd": true, "cmd.exe": true,
	"powershell": true, "powershell.exe": true, "pwsh": true, "pwsh.exe": true}

// ParseManifest reads and validates a manifest.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("%w: %s is not valid: %v", ErrInvalid, ManifestFile, err)
	}
	return m, m.Validate()
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Validate checks the manifest's shape and its least-privilege rules.
func (m Manifest) Validate() error {
	if !nameRe.MatchString(strings.TrimSpace(m.Name)) {
		return bad("the extension needs a name (letters, digits, spaces, dots and dashes, up to 80)")
	}
	if strings.TrimSpace(m.Version) == "" {
		return bad("the extension needs a version")
	}
	switch m.Kind {
	case KindMCPServer, KindToolPack:
	default:
		return bad("kind must be mcp_server or tool_pack")
	}
	if len(m.Servers) == 0 {
		return bad("the extension declares no MCP server")
	}
	creds := map[string]bool{}
	for _, c := range m.Credentials {
		if !keyRe.MatchString(c) {
			return bad("credential name %q may use only lowercase letters, digits, - and _", c)
		}
		creds[c] = true
	}
	servers := map[string]bool{}
	for _, s := range m.Servers {
		if !keyRe.MatchString(s.Name) {
			return bad("server name %q may use only lowercase letters, digits, - and _", s.Name)
		}
		if servers[s.Name] {
			return bad("two servers are named %q", s.Name)
		}
		servers[s.Name] = true
		if err := validateServer(s, creds); err != nil {
			return err
		}
	}
	if len(m.Tools) == 0 {
		return bad("the extension declares no tools; list every tool its servers offer so a person can review them")
	}
	seen := map[string]bool{}
	for _, t := range m.Tools {
		if !servers[t.Server] {
			return bad("tool %q names server %q, which the extension does not declare", t.Name, t.Server)
		}
		if !toolRe.MatchString(t.Name) {
			return bad("tool name %q is not valid", t.Name)
		}
		k := t.Server + "/" + t.Name
		if seen[k] {
			return bad("tool %q is declared twice", k)
		}
		seen[k] = true
	}
	for _, h := range m.Network {
		if strings.ContainsAny(h, "/: ") || h == "" {
			return bad("network entries are host names, not %q", h)
		}
	}
	switch m.Sandbox.Filesystem {
	case "", "none", "read_project":
	default:
		return bad("sandbox.filesystem must be none or read_project")
	}
	return nil
}

func validateServer(s Server, creds map[string]bool) error {
	hasCmd, hasURL := strings.TrimSpace(s.Command) != "", strings.TrimSpace(s.URL) != ""
	if hasCmd == hasURL {
		return bad("server %q needs exactly one of command or url", s.Name)
	}
	for k, v := range s.Env {
		if !envRe.MatchString(k) {
			return bad("server %q: environment variable %q is not valid", s.Name, k)
		}
		if err := checkCredRefs(s.Name, v, creds); err != nil {
			return err
		}
	}
	for _, v := range s.Headers {
		if err := checkCredRefs(s.Name, v, creds); err != nil {
			return err
		}
	}
	if hasURL {
		return CheckRemoteURL(s.URL)
	}
	return checkCommand(s)
}

func checkCredRefs(server, v string, creds map[string]bool) error {
	for _, m := range credRef.FindAllStringSubmatch(v, -1) {
		if !creds[m[1]] {
			return bad("server %q uses credential %q, which the extension does not list under credentials", server, m[1])
		}
	}
	if strings.HasPrefix(v, "credential:") && !creds[strings.TrimPrefix(v, "credential:")] {
		return bad("server %q uses %s, which the extension does not list under credentials", server, v)
	}
	return nil
}

func checkCommand(s Server) error {
	c := strings.TrimSpace(s.Command)
	base := strings.ToLower(path.Base(strings.ReplaceAll(c, `\`, "/")))
	if shells[base] {
		return bad("server %q: a shell cannot be the command; name the program to run", s.Name)
	}
	local := strings.HasPrefix(c, "./") || strings.HasPrefix(c, `.\`)
	if !local && !runtimes[c] {
		return bad("server %q: the command must be a file in the extension folder (./bin/server) or one of node, python, deno, bun, npx, uvx, docker, java, dotnet", s.Name)
	}
	if local {
		clean := path.Clean(strings.ReplaceAll(c, `\`, "/"))
		if strings.HasPrefix(clean, "..") {
			return bad("server %q: the command must stay inside the extension folder", s.Name)
		}
	}
	switch c {
	case "npx":
		if pkg := firstPositional(s.Args); pkg == "" || !exactVer.MatchString(pkg) {
			return bad("server %q: npx needs an exact package version, such as name@1.2.3", s.Name)
		}
	case "uvx":
		pkg := firstPositional(s.Args)
		if pkg == "" || !(pyExact.MatchString(pkg) || exactVer.MatchString(pkg)) {
			return bad("server %q: uvx needs an exact package version, such as name==1.2.3", s.Name)
		}
	case "docker":
		joined := strings.Join(s.Args, " ")
		if !strings.Contains(joined, "@sha256:") {
			return bad("server %q: docker images must be pinned by digest (image@sha256:...)", s.Name)
		}
		for _, a := range s.Args {
			if a == "--privileged" || strings.HasPrefix(a, "--network=host") || a == "--pid=host" {
				return bad("server %q: docker option %s is not allowed", s.Name, a)
			}
		}
	}
	return nil
}

func firstPositional(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// CheckRemoteURL accepts https addresses that are not private, loopback,
// link-local or cloud metadata addresses.
func CheckRemoteURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return bad("a remote MCP server must be an https address")
	}
	if u.User != nil {
		return bad("do not put a user name or token in the server address; use a credential")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") || host == "metadata" {
		return bad("a remote MCP server cannot be a local or internal address (%s)", host)
	}
	if ip := net.ParseIP(host); ip != nil && privateIP(ip) {
		return bad("a remote MCP server cannot be a private, local or metadata address (%s)", host)
	}
	return nil
}

func privateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("fd00:ec2::254"))
}

// ServerKey is the server name Guard sees for one server of an extension.
func ServerKey(extID, server string) string { return "ext-" + extID + "-" + server }

// Def is the Guard tool definition of a declared tool.
func (t Tool) Def(extID string) pins.ToolDef {
	return pins.ToolDef{Server: ServerKey(extID, t.Server), Name: t.Name, Description: t.Description, InputSchema: t.InputSchema}
}

// Hash is the SHA-256 of what the model sees about the tool.
func (t Tool) Hash() string {
	return pins.DefinitionHash(pins.ToolDef{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
}

// Hashes maps "server/tool" to each declared tool's hash.
func (m Manifest) Hashes() map[string]string {
	out := map[string]string{}
	for _, t := range m.Tools {
		out[t.Server+"/"+t.Name] = t.Hash()
	}
	return out
}

// Digest is one hash over a set of tool hashes; a person approves it.
func Digest(hashes map[string]string) string {
	keys := make([]string, 0, len(hashes))
	for k := range hashes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k + "\x00" + hashes[k] + "\n"))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Capabilities summarises what the extension may do.
func (m Manifest) Capabilities() Capabilities {
	c := Capabilities{Servers: []string{}, Commands: []string{}, Remote: []string{}, Credentials: append([]string{}, m.Credentials...),
		Network: append([]string{}, m.Network...), Filesystem: m.Sandbox.Filesystem}
	if c.Filesystem == "" {
		c.Filesystem = "none"
	}
	for _, s := range m.Servers {
		c.Servers = append(c.Servers, s.Name)
		if s.URL != "" {
			c.Remote = append(c.Remote, s.URL)
		} else {
			c.Commands = append(c.Commands, strings.TrimSpace(s.Command+" "+strings.Join(s.Args, " ")))
		}
	}
	sort.Strings(c.Credentials)
	sort.Strings(c.Network)
	return c
}
