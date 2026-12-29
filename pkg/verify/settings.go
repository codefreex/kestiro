// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// Settings are the user's own choices for running a project's tests. They
// live in Kestiro's folder on this computer, never in the project, because a
// project must not be able to widen what its own code may reach.
type Settings struct {
	Image string `yaml:"image,omitempty" json:"image,omitempty"`
	// PackagesInImage says that Image already holds everything the project
	// needs, so nothing is installed: the way to work without a network.
	PackagesInImage bool     `yaml:"packages_in_image,omitempty" json:"packages_in_image,omitempty"`
	SystemPackages  []string `yaml:"system_packages,omitempty" json:"system_packages,omitempty"`
	// Install replaces the command that installs packages.
	Install string `yaml:"install_command,omitempty" json:"install_command,omitempty"`
	// Build replaces the command that runs after it with the network off.
	Build         string `yaml:"build_command,omitempty" json:"build_command,omitempty"`
	MemoryMB      int    `yaml:"memory_mb,omitempty" json:"memory_mb,omitempty"`
	InstallMinute int    `yaml:"install_minutes,omitempty" json:"install_minutes,omitempty"`
}

// Registry is a package registry the user added.
type Registry struct {
	Host string `yaml:"host" json:"host"`
	// Type tells Kestiro which tool to point at it: pypi or go. Other tools
	// read the address from the project's own files.
	Type string `yaml:"type,omitempty" json:"type,omitempty"`
	URL  string `yaml:"url,omitempty" json:"url,omitempty"`
	// Private allows an address inside your own network.
	Private bool `yaml:"private,omitempty" json:"private,omitempty"`
	Git     bool `yaml:"git,omitempty" json:"git,omitempty"`
	// User makes the credential a user name and password; without it the
	// credential is sent as a token.
	User string `yaml:"user,omitempty" json:"user,omitempty"`
	// TokenEnv names the environment variable that holds the credential.
	TokenEnv string `yaml:"token_env,omitempty" json:"token_env,omitempty"`
	// Stored is true when the credential is in the system keychain.
	Stored bool `yaml:"stored,omitempty" json:"stored,omitempty"`
	// Projects limits it to these project folders (empty = every project).
	Projects []string `yaml:"projects,omitempty" json:"projects,omitempty"`
}

type registryFile struct {
	Registries []Registry `yaml:"registries"`
}

func settingsPath(home, root string) (string, error) {
	p, err := config.UserProjectPath(home, root)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(p), "proof.yaml"), nil
}

func registriesPath(home string) string { return filepath.Join(home, "registries.yaml") }

func readYAML(p string, v any) error {
	b, err := core.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", p, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && len(bytes.TrimSpace(b)) > 0 {
		return core.Usage("%s cannot be read: %v", p, err)
	}
	return nil
}

func writeYAML(p string, v any) error {
	b, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("save settings: %w", err)
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("save settings: %w", err)
	}
	if err := core.ReplaceFile(tmp, p); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("save settings: %w", err)
	}
	return nil
}

// LoadSettings reads the settings for a project (zero when there are none).
func LoadSettings(home, root string) (Settings, error) {
	var s Settings
	p, err := settingsPath(home, root)
	if err != nil {
		return s, err
	}
	if err := readYAML(p, &s); err != nil {
		return Settings{}, err
	}
	return s, s.check()
}

// SaveSettings writes them.
func SaveSettings(home, root string, s Settings) error {
	if err := s.check(); err != nil {
		return err
	}
	p, err := settingsPath(home, root)
	if err != nil {
		return err
	}
	return writeYAML(p, s)
}

func (s Settings) check() error {
	if s.Image != "" && !sandbox.ValidImage(s.Image) {
		return core.Usage("%q is not a container image name", s.Image)
	}
	if s.PackagesInImage && s.Image == "" {
		return core.Usage("name the image that has the packages: --image NAME --packages-in-image")
	}
	if s.PackagesInImage && (s.Install != "" || len(s.SystemPackages) > 0) {
		return core.Usage("packages are either in the image or installed: leave out the install command and the system packages, or --packages-in-image")
	}
	for _, p := range s.SystemPackages {
		if !sandbox.ValidSystemPackage(p) {
			return core.Usage("%q is not a system package name", p)
		}
	}
	if s.MemoryMB != 0 && (s.MemoryMB < 256 || s.MemoryMB > 65536) {
		return core.Usage("memory must be between 256 and 65536 MB")
	}
	if s.InstallMinute < 0 || s.InstallMinute > 240 {
		return core.Usage("the install time limit must be between 1 and 240 minutes")
	}
	return nil
}

// Registries lists the registries the user added.
func Registries(home string) ([]Registry, error) {
	var f registryFile
	if err := readYAML(registriesPath(home), &f); err != nil {
		return nil, err
	}
	return f.Registries, nil
}

var (
	envName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?$`)
)

// AddRegistry saves a registry, replacing one with the same host. A non-empty
// secret goes to the system keychain (or the encrypted key file), never into
// the settings file.
func AddRegistry(home string, r Registry, secret string, ks *keys.Store) error {
	r.Host = strings.ToLower(strings.TrimSpace(r.Host))
	if strings.Contains(r.Host, "://") {
		if r.URL == "" {
			r.URL = r.Host
		}
	}
	if r.URL != "" {
		u, err := url.Parse(r.URL)
		if err != nil || u.Host == "" || u.Scheme != "https" {
			return core.Usage("%q is not an https address", redactURL(r.URL))
		}
		if u.User != nil {
			return core.Usage("leave the user name and token out of the address; use --user with --token-env or --token-stdin")
		}
		if r.Host == "" || strings.Contains(r.Host, "://") {
			r.Host = strings.ToLower(u.Host)
		}
	}
	if !hostName.MatchString(r.Host) || strings.Contains(r.Host, "..") {
		return core.Usage("%q is not a host name", r.Host)
	}
	if sandbox.NeverARegistry(r.Host) {
		return core.Refused("%s is not a package registry: such an address can give away the credentials of a cloud server, so Kestiro never lets a project reach it", r.Host)
	}
	switch r.Type {
	case "", "pypi", "go":
	default:
		return core.Usage("unknown registry type %q (use pypi or go, or leave it out for npm, Maven, NuGet, Cargo, Composer and Bundler: they read the address from the project)", r.Type)
	}
	if r.Type != "" && r.URL == "" {
		return core.Usage("a %s registry needs its full address, for example https://%s/simple", r.Type, r.Host)
	}
	if r.TokenEnv != "" && !envName.MatchString(r.TokenEnv) {
		return core.Usage("%q is not an environment variable name", r.TokenEnv)
	}
	if secret != "" {
		if ks == nil {
			return core.Refused("there is no safe place to store the token on this computer; use --token-env instead")
		}
		if err := ks.Set(registryKey(r.Host), secret); err != nil {
			return err
		}
		r.Stored = true
	}
	list, err := Registries(home)
	if err != nil {
		return err
	}
	out := list[:0]
	for _, x := range list {
		if x.Host != r.Host {
			out = append(out, x)
		} else if x.Stored && secret == "" {
			r.Stored = true
		}
	}
	out = append(out, r)
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return writeYAML(registriesPath(home), registryFile{out})
}

func redactURL(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Redacted()
	}
	return "the address"
}

// RemoveRegistry deletes a registry and its stored credential.
func RemoveRegistry(home, host string, ks *keys.Store) (bool, error) {
	list, err := Registries(home)
	if err != nil {
		return false, err
	}
	host = strings.ToLower(strings.TrimSpace(host))
	out, found := list[:0], false
	for _, x := range list {
		if x.Host != host {
			out = append(out, x)
			continue
		}
		found = true
		if x.Stored && ks != nil {
			if err := ks.Delete(registryKey(host)); err != nil {
				return false, err
			}
		}
	}
	if !found {
		return false, nil
	}
	return true, writeYAML(registriesPath(home), registryFile{out})
}

func registryKey(host string) string {
	sum := sha256.Sum256([]byte(host))
	return "registry-" + hex.EncodeToString(sum[:])[:24]
}

func (r Registry) applies(root string) bool {
	if len(r.Projects) == 0 {
		return true
	}
	for _, p := range r.Projects {
		if sameFolder(p, root) {
			return true
		}
	}
	return false
}

func sameFolder(a, b string) bool {
	x, err1 := filepath.Abs(a)
	y, err2 := filepath.Abs(b)
	return err1 == nil && err2 == nil && (x == y || strings.EqualFold(x, y) && filepath.Separator == '\\')
}

// secret finds the credential: the environment first, then the keychain.
func (r Registry) secret(ks *keys.Store) (string, error) {
	if r.TokenEnv == "" && !r.Stored {
		return "", nil
	}
	if v := strings.TrimSpace(os.Getenv(r.TokenEnv)); r.TokenEnv != "" && v != "" {
		return v, nil
	}
	if r.Stored && ks != nil {
		if v, _, err := ks.Lookup(registryKey(r.Host)); err == nil && v != "" {
			return v, nil
		}
	}
	if r.TokenEnv != "" {
		return "", core.Usage("the environment variable %s, which holds the token for %s, is not set", r.TokenEnv, r.Host)
	}
	return "", core.Usage("the token for %s is no longer in the key storage; add the registry again", r.Host)
}

// download turns a registry into what the download step needs, plus the
// settings that point tools at it. The credential stays outside the
// container: Kestiro's proxy adds it to requests for this host only.
func (r Registry) download(ks *keys.Store) (sandbox.DownloadHost, map[string]string, error) {
	d := sandbox.DownloadHost{Host: r.Host, Private: r.Private, Git: r.Git}
	sec, err := r.secret(ks)
	if err != nil {
		return d, nil, err
	}
	switch {
	case sec == "":
	case r.User != "":
		d.Authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(r.User+":"+sec))
	default:
		d.Authorization = "Bearer " + sec
	}
	env := map[string]string{}
	if r.TokenEnv != "" {
		// Project files often name the variable (as in ${NPM_TOKEN}). Tools
		// refuse to start without it, so they get a word that is no secret.
		env[r.TokenEnv] = "added-outside-by-kestiro"
	}
	switch r.Type {
	case "pypi":
		env["PIP_EXTRA_INDEX_URL"], env["UV_EXTRA_INDEX_URL"] = r.URL, r.URL
	case "go":
		env["GOPROXY"] = r.URL + ",https://proxy.golang.org"
	}
	return d, env, nil
}

// openKeys opens the key storage the way the rest of Kestiro does.
func openKeys(ctx context.Context, home string) *keys.Store {
	mode := ""
	if cfg, err := config.Load(filepath.Join(home, config.FileName)); err == nil && cfg != nil {
		mode = cfg.Keys.Backend
	}
	ks, err := keys.Open(ctx, keys.Options{Home: home, Mode: mode})
	if err != nil {
		return nil
	}
	return ks
}
