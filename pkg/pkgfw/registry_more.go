// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func (r *Registry) goBase() string {
	if r.Go == "" {
		return DefaultGo
	}
	return strings.TrimRight(r.Go, "/")
}

func (r *Registry) mavenBase() string {
	if r.Maven == "" {
		return DefaultMaven
	}
	return strings.TrimRight(r.Maven, "/")
}

func (r *Registry) cratesBase() string {
	if r.Crates == "" {
		return DefaultCrates
	}
	return strings.TrimRight(r.Crates, "/")
}

func (r *Registry) packagistBase() string {
	if r.Packagist == "" {
		return DefaultPackagist
	}
	return strings.TrimRight(r.Packagist, "/")
}

// GoVersions lists module versions from the Go proxy.
func (r *Registry) GoVersions(ctx context.Context, module string) ([]string, error) {
	key := "go|" + module
	if v, ok := r.get(key); ok {
		return v.([]string), nil
	}
	b, _, err := r.fetch(ctx, r.goBase()+"/"+escapeGoModule(module)+"/@v/list", "text/plain", "")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if v := strings.TrimSpace(line); v != "" {
			out = append(out, v)
		}
	}
	r.put(key, out)
	return out, nil
}

type goInfo struct {
	Version string    `json:"Version"`
	Time    time.Time `json:"Time"`
}

// GoInfo is one module version's metadata.
func (r *Registry) GoInfo(ctx context.Context, module, version string) (goInfo, error) {
	var info goInfo
	b, _, err := r.fetch(ctx, r.goBase()+"/"+escapeGoModule(module)+"/@v/"+url.PathEscape(version)+".info", "application/json", "")
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(b, &info); err != nil {
		return info, fmt.Errorf("read Go module metadata: %w", err)
	}
	return info, nil
}

func escapeGoModule(module string) string {
	parts := strings.Split(module, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

type mavenMeta struct {
	Versioning struct {
		Latest   string `xml:"latest"`
		Release  string `xml:"release"`
		Versions struct {
			Version []string `xml:"version"`
		} `xml:"versions"`
	} `xml:"versioning"`
}

// MavenVersions lists versions of group:artifact.
func (r *Registry) MavenVersions(ctx context.Context, name string) ([]string, string, error) {
	group, artifact, ok := splitMaven(name)
	if !ok {
		return nil, "", fmt.Errorf("%q is not a Maven name (use group:artifact)", name)
	}
	key := "maven|" + name
	if v, ok := r.get(key); ok {
		m := v.(mavenMeta)
		return m.Versioning.Versions.Version, firstNonEmpty(m.Versioning.Release, m.Versioning.Latest), nil
	}
	u := r.mavenBase() + "/" + strings.ReplaceAll(group, ".", "/") + "/" + url.PathEscape(artifact) + "/maven-metadata.xml"
	b, _, err := r.fetch(ctx, u, "application/xml", "")
	if err != nil {
		return nil, "", err
	}
	var m mavenMeta
	if err := xml.Unmarshal(b, &m); err != nil {
		return nil, "", fmt.Errorf("read Maven metadata: %w", err)
	}
	r.put(key, m)
	return m.Versioning.Versions.Version, firstNonEmpty(m.Versioning.Release, m.Versioning.Latest), nil
}

func splitMaven(name string) (group, artifact string, ok bool) {
	group, artifact, ok = strings.Cut(name, ":")
	return group, artifact, ok && group != "" && artifact != ""
}

type cratesDoc struct {
	Crate struct {
		Name       string `json:"name"`
		MaxVersion string `json:"max_version"`
	} `json:"crate"`
	Versions []struct {
		Num       string    `json:"num"`
		CreatedAt time.Time `json:"created_at"`
		Yanked    bool      `json:"yanked"`
	} `json:"versions"`
}

// CratesProject fetches a crate and its versions.
func (r *Registry) CratesProject(ctx context.Context, name string) (*cratesDoc, error) {
	key := "crates|" + name
	if v, ok := r.get(key); ok {
		return v.(*cratesDoc), nil
	}
	b, _, err := r.fetch(ctx, r.cratesBase()+"/api/v1/crates/"+url.PathEscape(name), "application/json", "")
	if err != nil {
		return nil, err
	}
	var doc cratesDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("read crates.io metadata: %w", err)
	}
	r.put(key, &doc)
	return &doc, nil
}

type packagistDoc struct {
	Packages map[string][]struct {
		Version string `json:"version"`
		Time    string `json:"time"`
	} `json:"packages"`
}

// PackagistProject fetches a Composer package.
func (r *Registry) PackagistProject(ctx context.Context, name string) (*packagistDoc, error) {
	key := "packagist|" + name
	if v, ok := r.get(key); ok {
		return v.(*packagistDoc), nil
	}
	b, _, err := r.fetch(ctx, r.packagistBase()+"/p2/"+name+".json", "application/json", "")
	if err != nil {
		return nil, err
	}
	var doc packagistDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("read Packagist metadata: %w", err)
	}
	r.put(key, &doc)
	return &doc, nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
