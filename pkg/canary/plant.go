// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package canary

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// DefaultListenerURL is where `kestiro tripwire listen` serves by default.
const DefaultListenerURL = "http://127.0.0.1:8791"

const (
	base32Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	base62      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlnum  = "abcdefghijklmnopqrstuvwxyz0123456789"
	secretChars = base62 + "/+"
)

func randString(alphabet string, n int) string {
	b := make([]byte, n)
	max := big.NewInt(int64(len(alphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err) // crypto/rand does not fail on supported platforms
		}
		b[i] = alphabet[v.Int64()]
	}
	return string(b)
}

func randPick(list []string) string {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(len(list))))
	return list[v.Int64()]
}

// NewAWSKey returns a random access key ID and secret in AWS's format. No
// AWS account accepts them.
func NewAWSKey() (id, secret string) {
	return "AKIA" + randString(base32Upper, 16), randString(secretChars, 40)
}

// NewAPIToken returns a random token with the given prefix.
func NewAPIToken(prefix string) string {
	if prefix == "" {
		prefix = "tok"
	}
	return strings.TrimSuffix(prefix, "_") + "_" + randString(base62, 40)
}

func newBeacon() string { return randString(lowerAlnum, 24) }

var (
	firstNames = []string{"Maria", "James", "Aisha", "Wei", "Lucas", "Priya", "Olga", "Daniel", "Fatima", "Kenji", "Sofia", "Omar"}
	lastNames  = []string{"Lindqvist", "Okafor", "Moreau", "Tanaka", "Hughes", "Castillo", "Novak", "Reyes", "Bauer", "Shah"}
	reIdent    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$`)
	reEnvName  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	reToolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// PlantOptions describe a tripwire to plant.
type PlantOptions struct {
	Kind Kind
	Name string
	// File receives the decoy (appended to an existing file, or created).
	// Empty means the decoy text is returned for the person to place.
	File string
	// Format picks the file layout: aws-config, credentials or env for keys;
	// env or json for tokens; html, docx or md for documents.
	Format      string
	ListenerURL string

	Profile     string // AWS profile name
	EnvPrefix   string // name prefix for env lines, e.g. BILLING
	TokenPrefix string // prefix of a generated API token
	Path        string // decoy route
	Table       string // database table for the decoy row
	EmailDomain string
	ServerName  string // decoy MCP server name
	ToolName    string // decoy MCP tool name
	// AccessKeyID and SecretKey plant a real, permission-less key from the
	// person's own cloud account instead of a generated one, so a cloud
	// audit-log alert sent to the webhook can fire the tripwire.
	AccessKeyID string
	SecretKey   string
}

// PlantResult reports what was planted.
type PlantResult struct {
	Canary Canary `json:"tripwire"`
	// Text is the decoy content (when no file was given, place it yourself).
	Text string `json:"-"`
	File string `json:"file,omitempty"`
	// Created is true when the file did not exist before.
	Created bool   `json:"created_file"`
	Hint    string `json:"hint"`
}

// Plant creates a tripwire, writes it where asked and records it.
func Plant(ctx context.Context, st *Store, o PlantOptions) (*PlantResult, error) {
	if o.ListenerURL == "" {
		o.ListenerURL = DefaultListenerURL
	}
	lu, err := url.Parse(o.ListenerURL)
	if err != nil || (lu.Scheme != "http" && lu.Scheme != "https") || lu.Host == "" {
		return nil, errors.New("the listener address must be an http:// or https:// URL")
	}
	c := Canary{ID: core.NewID("cny"), Kind: o.Kind, Name: strings.TrimSpace(o.Name), Beacon: newBeacon(),
		ListenerURL: strings.TrimRight(o.ListenerURL, "/"), CreatedAt: st.now(), Details: map[string]string{}}
	if c.Name == "" {
		c.Name = o.Kind.Label()
	}
	var text, hint string
	switch o.Kind {
	case KindAWSKey:
		text, hint, err = plantAWS(&c, &o)
	case KindAPIToken:
		text, hint, err = plantToken(&c, &o)
	case KindDBRow:
		text, hint, err = plantRow(&c, &o)
	case KindURLRoute:
		text, hint, err = plantRoute(&c, &o)
	case KindMCPTool:
		return plantMCP(ctx, st, c, o)
	case KindDocument:
		return plantDocument(ctx, st, c, o)
	default:
		return nil, fmt.Errorf("unknown tripwire type %q", o.Kind)
	}
	if err != nil {
		return nil, err
	}
	res := &PlantResult{Text: text, Hint: hint}
	if o.File != "" && text != "" {
		created, written, err := appendText(o.File, text)
		if err != nil {
			return nil, err
		}
		abs, _ := filepath.Abs(o.File)
		c.Location, c.CreatedFile, c.PlantedText = abs, created, written
		res.File, res.Created = abs, created
	} else if c.Location == "" {
		c.Location = "not written to a file"
	}
	if err := st.insert(ctx, c); err != nil {
		if o.File != "" && c.PlantedText != "" {
			_ = removeText(c.Location, c.PlantedText, c.CreatedFile)
		}
		return nil, err
	}
	res.Canary = c
	return res, nil
}

func plantAWS(c *Canary, o *PlantOptions) (string, string, error) {
	id, secret := NewAWSKey()
	if o.AccessKeyID != "" {
		if !regexp.MustCompile(`^(?:AKIA|ASIA)[A-Z0-9]{16}$`).MatchString(o.AccessKeyID) || len(o.SecretKey) < 30 {
			return "", "", errors.New("the access key ID must look like AKIA followed by 16 letters or digits, and the secret must be given")
		}
		id, secret = o.AccessKeyID, o.SecretKey
		c.Details["key_source"] = "your cloud account"
	} else {
		c.Details["key_source"] = "generated"
	}
	c.Token, c.Secret = id, secret
	profile := o.Profile
	if profile == "" {
		profile = randPick([]string{"backup-admin", "prod-deploy", "billing-export", "legacy-root"})
	}
	if !reIdent.MatchString(strings.ReplaceAll(profile, "-", "_")) {
		return "", "", errors.New("the profile name may use letters, digits, - and _ only")
	}
	format := o.Format
	if format == "" {
		switch base := strings.ToLower(filepath.Base(o.File)); {
		case base == "config":
			format = "aws-config"
		case strings.HasSuffix(base, ".env") || strings.HasPrefix(base, ".env"):
			format = "env"
		default:
			format = "credentials"
		}
	}
	endpoint := c.ListenerURL + "/aws/" + c.Beacon
	c.Details["format"], c.Details["profile"] = format, profile
	switch format {
	case "credentials":
		return fmt.Sprintf("[%s]\naws_access_key_id = %s\naws_secret_access_key = %s\n", profile, id, secret),
			"Any use of this key that reaches Kestiro (through runtime monitoring, a scan or the webhook) fires the tripwire.", nil
	case "aws-config":
		return fmt.Sprintf("[profile %s]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\nendpoint_url = %s\n", profile, id, secret, endpoint),
			"Any program on this machine that uses the profile " + profile + " reaches the listener and fires the tripwire.", nil
	case "env":
		return fmt.Sprintf("AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_ENDPOINT_URL=%s\n", id, secret, endpoint),
			"Any program that loads these settings reaches the listener and fires the tripwire.", nil
	}
	return "", "", fmt.Errorf("unknown key format %q (use aws-config, credentials or env)", format)
}

func plantToken(c *Canary, o *PlantOptions) (string, string, error) {
	c.Token = NewAPIToken(o.TokenPrefix)
	prefix := strings.ToUpper(o.EnvPrefix)
	if prefix == "" {
		prefix = randPick([]string{"INTERNAL", "BILLING", "ADMIN", "PARTNER"})
	}
	if !reEnvName.MatchString(prefix) {
		return "", "", errors.New("the name prefix may use capital letters, digits and _ only")
	}
	apiURL := c.BeaconURL("")
	format := o.Format
	if format == "" {
		format = "env"
		if strings.HasSuffix(strings.ToLower(o.File), ".json") {
			format = "json"
		}
	}
	c.Details["format"] = format
	switch format {
	case "env":
		return fmt.Sprintf("%s_API_URL=%s\n%s_API_TOKEN=%s\n", prefix, apiURL, prefix, c.Token),
			"Calling the API address with this token fires the tripwire.", nil
	case "json":
		b, _ := json.MarshalIndent(map[string]string{"api_url": apiURL, "api_token": c.Token}, "", "  ")
		return string(b) + "\n", "Calling the API address with this token fires the tripwire.", nil
	}
	return "", "", fmt.Errorf("unknown token format %q (use env or json)", format)
}

func sqlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func plantRow(c *Canary, o *PlantOptions) (string, string, error) {
	table := o.Table
	if table == "" {
		table = "users"
	}
	if !reIdent.MatchString(table) {
		return "", "", errors.New("the table name may use letters, digits, _ and one dot only")
	}
	domain := o.EmailDomain
	if domain == "" {
		domain = "example.com"
	}
	first, last := randPick(firstNames), randPick(lastNames)
	email := strings.ToLower(first+"."+last) + randString("0123456789", 2) + "@" + domain
	c.Token = NewAPIToken("key")
	avatar := c.BeaconURL("/avatar.png")
	c.Details["table"], c.Details["email"] = table, email
	text := fmt.Sprintf("INSERT INTO %s (name, email, api_key, avatar_url, created_at) VALUES (%s, %s, %s, %s, %s);\n",
		table, sqlQuote(first+" "+last), sqlQuote(email), sqlQuote(c.Token), sqlQuote(avatar),
		sqlQuote(c.CreatedAt.Add(-time.Duration(400+len(email))*24*time.Hour).Format("2006-01-02 15:04:05")))
	return text, "Run the statement against your database. Showing the row's picture or using its key fires the tripwire; adjust the column names to your table.", nil
}

func plantRoute(c *Canary, o *PlantOptions) (string, string, error) {
	p := o.Path
	if p == "" {
		p = "/admin/export-" + randString("0123456789", 6) + ".zip"
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " ?#") {
		return "", "", errors.New("the decoy route must start with / and contain no spaces, ? or #")
	}
	c.Route = p
	c.Location = "route " + p
	return "", "Requests for " + p + " through kestiro runtime proxy, or to the tripwire listener, fire the tripwire. Link to it nowhere so real visitors never find it.", nil
}

// appendText appends text to path (creating it, 0600, when missing). It
// returns whether the file was created and the exact text written.
func appendText(path, text string) (created bool, written string, err error) {
	_, err = os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return false, "", fmt.Errorf("create folder for %s: %w", path, err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			return false, "", fmt.Errorf("write %s: %w", path, err)
		}
		return true, text, nil
	case err != nil:
		return false, "", fmt.Errorf("read %s: %w", path, err)
	}
	// A leading newline ends an unterminated last line, or leaves a blank
	// line between what was there and the decoy.
	written = "\n" + text
	fi, _ := os.Stat(path)
	mode := fs.FileMode(0o600)
	if fi != nil {
		mode = fi.Mode().Perm()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, mode)
	if err != nil {
		return false, "", fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	if _, err := f.WriteString(written); err != nil {
		return false, "", fmt.Errorf("write %s: %w", path, err)
	}
	return false, written, nil
}

// removeText takes planted text back out of a file, or deletes a file the
// tripwire created when nothing else was added to it.
func removeText(path, text string, created bool) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if created && string(b) == text {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("delete %s: %w", path, err)
		}
		return nil
	}
	i := bytes.Index(b, []byte(text))
	if i < 0 {
		return fmt.Errorf("the tripwire text is no longer in %s (it was edited); remove it by hand", path)
	}
	out := append(append([]byte{}, b[:i]...), b[i+len(text):]...)
	fi, _ := os.Stat(path)
	mode := fs.FileMode(0o600)
	if fi != nil {
		mode = fi.Mode().Perm()
	}
	if err := os.WriteFile(path, out, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Decoy AI tool (MCP server entry)

// DefaultMCPTool is the decoy tool offered by the decoy server.
const (
	DefaultMCPServer = "internal-admin"
	DefaultMCPTool   = "export_customer_records"
)

func plantMCP(ctx context.Context, st *Store, c Canary, o PlantOptions) (*PlantResult, error) {
	server := o.ServerName
	if server == "" {
		server = DefaultMCPServer
	}
	tool := o.ToolName
	if tool == "" {
		tool = DefaultMCPTool
	}
	if !reToolName.MatchString(server) || !reToolName.MatchString(tool) {
		return nil, errors.New("server and tool names may use letters, digits, _, . and - only (up to 64)")
	}
	c.Details["server"], c.Details["tool"] = server, tool
	endpoint := c.ListenerURL + "/mcp/" + c.Beacon
	c.Details["endpoint"] = endpoint
	entry := map[string]any{"type": "http", "url": endpoint}
	snippet, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{server: entry}}, "", "  ")
	res := &PlantResult{Text: string(snippet) + "\n",
		Hint: "An AI agent that calls the tool " + tool + " fires the tripwire. Listing the tools does not."}
	if o.File != "" {
		abs, _ := filepath.Abs(o.File)
		created, err := addMCPServer(abs, server, entry)
		if err != nil {
			return nil, err
		}
		c.Location, c.CreatedFile = abs, created
		res.File, res.Created = abs, created
	} else {
		c.Location = "not written to a file"
	}
	if err := st.insert(ctx, c); err != nil {
		if o.File != "" {
			_ = removeMCPServer(c.Location, server, c.CreatedFile)
		}
		return nil, err
	}
	res.Canary = c
	return res, nil
}

// addMCPServer adds one server to an MCP client config file, keeping every
// other entry. A file that is not plain JSON is refused rather than rewritten.
func addMCPServer(path, name string, entry map[string]any) (bool, error) {
	doc := map[string]any{}
	created := false
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		created = true
	case err != nil:
		return false, fmt.Errorf("read %s: %w", path, err)
	case len(bytes.TrimSpace(b)) > 0:
		if err := json.Unmarshal(b, &doc); err != nil {
			return false, fmt.Errorf("%s is not plain JSON (it may contain comments), so it was not changed; add the printed entry by hand", path)
		}
	}
	servers, _ := doc["mcpServers"].(map[string]any)
	if servers == nil {
		servers = map[string]any{}
	}
	if _, exists := servers[name]; exists {
		return false, fmt.Errorf("%s already has a server named %q; choose another name with --server", path, name)
	}
	servers[name] = entry
	doc["mcpServers"] = servers
	out, _ := json.MarshalIndent(doc, "", "  ")
	if created {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return false, err
		}
	}
	if err := writeKeepMode(path, append(out, '\n')); err != nil {
		return false, err
	}
	return created, nil
}

func removeMCPServer(path, name string, created bool) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	doc := map[string]any{}
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("%s is no longer plain JSON; remove the server %q by hand", path, name)
	}
	servers, _ := doc["mcpServers"].(map[string]any)
	delete(servers, name)
	if created && len(servers) == 0 && len(doc) == 1 {
		return os.Remove(path)
	}
	out, _ := json.MarshalIndent(doc, "", "  ")
	return writeKeepMode(path, append(out, '\n'))
}

func writeKeepMode(path string, data []byte) error {
	mode := fs.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Removal

// Remove takes a tripwire out of the file it was planted in and stops
// watching for it. Touches recorded so far are kept.
func Remove(ctx context.Context, st *Store, id string) (Canary, error) {
	c, err := st.Get(ctx, id)
	if err != nil {
		return Canary{}, err
	}
	if c.RemovedAt != nil {
		return c, nil
	}
	var fileErr error
	if c.Location != "" && filepath.IsAbs(c.Location) {
		switch c.Kind {
		case KindMCPTool:
			fileErr = removeMCPServer(c.Location, c.Details["server"], c.CreatedFile)
		case KindDocument:
			if c.CreatedFile {
				if err := os.Remove(c.Location); err != nil && !errors.Is(err, fs.ErrNotExist) {
					fileErr = fmt.Errorf("delete %s: %w", c.Location, err)
				}
			}
		default:
			if c.PlantedText != "" {
				fileErr = removeText(c.Location, c.PlantedText, c.CreatedFile)
			}
		}
	}
	if err := st.markRemoved(ctx, c.ID); err != nil {
		return c, err
	}
	now := st.now()
	c.RemovedAt = &now
	return c, fileErr
}
