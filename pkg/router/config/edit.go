// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/redact"
)

func isWindows() bool { return runtime.GOOS == "windows" }

// ErrSecretValue is returned when someone tries to put a key in the config file.
var ErrSecretValue = errors.New("this looks like a key or password. Keys are never written to the config file; use kestiro models connect <provider> to store it in the system keychain")

// SplitKey splits a dotted key. Parts with dots or colons can be quoted:
// prices."openai:gpt-4.1".input_per_mtok
func SplitKey(key string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case c == '.' && !inQuote:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if inQuote {
		return nil, fmt.Errorf("setting name %q has an unclosed quote", key)
	}
	parts = append(parts, cur.String())
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("setting name %q has an empty part", key)
		}
	}
	return parts, nil
}

// Get returns the effective value (defaults included) at key as a Go value:
// a scalar string, or a map/slice for sections. An empty key returns everything.
func (c *Config) Get(key string) (any, error) {
	b, err := yaml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(b, &root); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if key == "" {
		return root, nil
	}
	parts, err := SplitKey(key)
	if err != nil {
		return nil, err
	}
	var cur any = root
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s is not a setting (no such section)", key)
		}
		v, ok := m[p]
		if !ok {
			return nil, fmt.Errorf("%s is not set", key)
		}
		cur = v
	}
	return cur, nil
}

// Set changes one value in the file at path, keeping comments and the order
// of other settings, then validates the result before writing. The value is
// read as YAML, so numbers, true/false and [a, b] lists work.
func Set(path, key, value string) (*Config, error) {
	return SetMany(path, [][2]string{{key, value}})
}

// SetMany changes several values at once and validates only the result, so
// settings that depend on each other (a provider's kind and address) can be
// added together. Nothing is written if any change is refused.
func SetMany(path string, pairs [][2]string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var doc yaml.Node
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, friendlyYAML(err))
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("config %s is not a settings file (expected key: value lines)", path)
	}
	for _, kv := range pairs {
		key, value := kv[0], kv[1]
		parts, err := SplitKey(key)
		if err != nil {
			return nil, err
		}
		if looksSecret(parts, value) {
			return nil, ErrSecretValue
		}
		valNode, err := parseValue(value)
		if err != nil {
			return nil, err
		}
		if err := setNode(doc.Content[0], parts, valNode); err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	cfg := Defaults()
	cfg.Path = path
	if err := decodeInto(buf.Bytes(), cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := writeFile(path, buf.Bytes()); err != nil {
		return nil, err
	}
	cfg.Exists = true
	return cfg, nil
}

func parseValue(v string) (*yaml.Node, error) {
	if strings.TrimSpace(v) == "" {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ""}, nil
	}
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(v), &n); err != nil {
		// Not valid YAML: keep it as a plain string.
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}, nil
	}
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		c := n.Content[0]
		c.HeadComment, c.LineComment, c.FootComment = "", "", ""
		return c, nil
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}, nil
}

func setNode(m *yaml.Node, path []string, val *yaml.Node) error {
	for i, seg := range path {
		if m.Kind != yaml.MappingNode {
			return fmt.Errorf("%s is a value, not a section", strings.Join(path[:i], "."))
		}
		idx := -1
		for j := 0; j+1 < len(m.Content); j += 2 {
			if m.Content[j].Value == seg {
				idx = j
				break
			}
		}
		last := i == len(path)-1
		if last {
			if idx >= 0 {
				// Keep any comment attached to the old value.
				val.LineComment = m.Content[idx+1].LineComment
				m.Content[idx+1] = val
			} else {
				m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}, val)
			}
			return nil
		}
		if idx < 0 {
			child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}, child)
			m = child
			continue
		}
		next := m.Content[idx+1]
		if next.Kind == yaml.ScalarNode && (next.Tag == "!!null" || next.Value == "") {
			next.Kind, next.Tag, next.Value = yaml.MappingNode, "!!map", ""
		}
		m = next
	}
	return nil
}

// looksSecret refuses obvious keys: secret-shaped values, or key-like setting names.
func looksSecret(parts []string, value string) bool {
	if redact.Contains(value) || opaqueToken(value) {
		return true
	}
	last := strings.ToLower(parts[len(parts)-1])
	if strings.HasSuffix(last, "_env") {
		return false
	}
	// Switches and numbers (no_key: true) are not secrets.
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "false", "yes", "no", "on", "off":
		return false
	}
	if _, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
		return false
	}
	for _, piece := range strings.FieldsFunc(last, func(r rune) bool { return r == '_' || r == '-' }) {
		switch piece {
		case "key", "apikey", "secret", "token", "password", "passwd", "passphrase", "credential", "credentials":
			return strings.TrimSpace(value) != ""
		}
	}
	return false
}

// opaqueToken spots long random strings (upper, lower and digits mixed, no
// separators), the usual shape of API keys that have no known prefix.
func opaqueToken(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 24 || strings.ContainsAny(v, " ./:,[]{}") {
		return false
	}
	var up, lo, dg bool
	for _, c := range v {
		switch {
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= 'a' && c <= 'z':
			lo = true
		case c >= '0' && c <= '9':
			dg = true
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	return up && lo && dg
}
