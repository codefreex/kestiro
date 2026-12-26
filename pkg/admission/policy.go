// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package admission checks what goes into a Kubernetes cluster before it
// runs: safe settings, signed images, images without flaws that attackers
// use, and who may deploy where.
//
// The API server asks the controller about every new or changed workload.
// The controller only watches at first: it lets everything through and
// writes down what it would have blocked. The owner turns blocking on for
// each namespace, and also chooses there what happens when the controller
// itself cannot answer.
package admission

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Modes of a namespace.
const (
	ModeOff     = "off"
	ModeWatch   = "watch"
	ModeEnforce = "enforce"
)

// Actions of a rule.
const (
	Off   = "off"
	Warn  = "warn"
	Block = "block"
)

// Rules by their name in the policy file.
const (
	RulePrivileged   = "privileged"
	RuleHostAccess   = "host_access"
	RuleHostFiles    = "host_files"
	RuleHostPorts    = "host_ports"
	RuleAddedRights  = "added_rights"
	RuleUnconfined   = "unconfined"
	RuleRootUser     = "root_user"
	RuleGainRights   = "gain_rights"
	RuleLatestTag    = "latest_tag"
	RuleNoLimits     = "no_limits"
	RuleRegistry     = "registry"
	RuleSignature    = "signature"
	RuleExploited    = "known_exploited"
	RuleBlockedImage = "blocked_image"
	RuleWho          = "who_may_deploy"
)

// defaults are the actions when the policy does not name a rule.
var defaults = map[string]string{
	RulePrivileged: Block, RuleHostAccess: Block, RuleHostFiles: Block, RuleAddedRights: Block, RuleUnconfined: Block,
	RuleHostPorts: Warn, RuleRootUser: Warn, RuleGainRights: Off, RuleLatestTag: Warn, RuleNoLimits: Off,
	RuleRegistry: Block, RuleSignature: Block, RuleExploited: Warn, RuleBlockedImage: Block, RuleWho: Block,
}

// Policy is the policy file.
type Policy struct {
	// Mode for namespaces without a rule of their own.
	Mode       string            `yaml:"mode"`
	Rules      map[string]string `yaml:"rules"`
	Images     Images            `yaml:"images"`
	Namespaces []Namespace       `yaml:"namespaces"`
	Deployers  []Deployers       `yaml:"who_may_deploy"`
	Allow      []Exception       `yaml:"allow"`
}

// Images are the rules for container images.
type Images struct {
	// Registries lists where images may come from. Empty means anywhere.
	Registries []string `yaml:"registries"`
	Signatures []Signed `yaml:"signatures"`
	// Machines are the kinds of machines of the cluster, such as arm64. Empty
	// means the kind that the controller itself runs on.
	Machines []string `yaml:"machines"`
	// NotCheckedYet says what happens while the first check of an image for
	// known exploited flaws is still running.
	NotCheckedYet string `yaml:"not_checked_yet"`
	// WithoutFix is the action for an exploited flaw that has no fix yet.
	WithoutFix string `yaml:"without_fix"`
	// Pin replaces a tag with the exact image that was checked.
	Pin *bool `yaml:"pin"`
	// Blocked lists images that must not run, by digest or by name.
	Blocked []BlockedImage `yaml:"blocked"`
}

// Signed says who must have signed the images that match.
type Signed struct {
	Images     []string   `yaml:"images"`
	Keys       []string   `yaml:"keys"`       // public keys as PEM text
	Identities []Identity `yaml:"identities"` // for signatures without a key
}

// Identity is a sign-in that may sign, for example a build pipeline.
type Identity struct {
	Issuer  string `yaml:"issuer"`
	Subject string `yaml:"subject"` // * stands for any text
}

// BlockedImage is an image with a confirmed critical finding.
type BlockedImage struct {
	Image  string `yaml:"image"`
	Reason string `yaml:"reason"`
}

// Namespace changes the mode and rules for some namespaces.
type Namespace struct {
	Names []string          `yaml:"names"`
	Mode  string            `yaml:"mode"`
	Rules map[string]string `yaml:"rules"`
}

// Deployers says who may deploy into some namespaces.
type Deployers struct {
	Namespaces      []string `yaml:"namespaces"`
	Users           []string `yaml:"users"`
	Groups          []string `yaml:"groups"`
	ServiceAccounts []string `yaml:"service_accounts"` // namespace/name
}

// Exception lets named workloads break named rules.
type Exception struct {
	Namespaces []string `yaml:"namespaces"`
	Names      []string `yaml:"names"`
	Images     []string `yaml:"images"`
	Rules      []string `yaml:"rules"`
	Reason     string   `yaml:"reason"`
	Until      string   `yaml:"until"` // a day, 2026-12-31
}

//go:embed policy.yaml
var defaultPolicy []byte

// DefaultPolicy is the policy file to start with, with notes.
func DefaultPolicy() []byte { return bytes.Clone(defaultPolicy) }

// system namespaces hold the parts of the cluster itself. Blocking there can
// stop the whole cluster, so they are only watched unless the policy names
// them exactly.
var system = []string{"kube-system", "kube-public", "kube-node-lease"}

// Load reads and checks a policy file.
func Load(file string) (*Policy, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	p, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return p, nil
}

// Parse reads and checks a policy. A name that it does not know is an error:
// a rule with a typing mistake would protect nothing.
func Parse(b []byte) (*Policy, error) {
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	p := &Policy{}
	if err := d.Decode(p); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return p, p.check()
}

func (p *Policy) check() error {
	if p.Mode == "" {
		p.Mode = ModeWatch
	}
	modes, actions := []string{ModeOff, ModeWatch, ModeEnforce}, []string{Off, Warn, Block}
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	mode := func(where, m string) {
		if !slices.Contains(modes, m) {
			bad("%s: mode must be off, watch or enforce, not %q", where, m)
		}
	}
	rules := func(where string, rs map[string]string) {
		for r, a := range rs {
			if _, ok := defaults[r]; !ok {
				bad("%s: there is no rule %q", where, r)
			} else if !slices.Contains(actions, a) {
				bad("%s: %s must be off, warn or block, not %q", where, r, a)
			}
		}
	}
	names := func(where string, list ...string) {
		for _, n := range list {
			if _, err := path.Match(n, ""); err != nil || strings.TrimSpace(n) == "" {
				bad("%s: %q is not a name or pattern", where, n)
			}
		}
	}
	mode("mode", p.Mode)
	rules("rules", p.Rules)
	for i, n := range p.Namespaces {
		at := fmt.Sprintf("namespaces[%d]", i)
		if len(n.Names) == 0 {
			bad("%s: names is empty", at)
		}
		names(at, n.Names...)
		if n.Mode != "" {
			mode(at, n.Mode)
		}
		rules(at, n.Rules)
	}
	im := &p.Images
	if im.NotCheckedYet == "" {
		im.NotCheckedYet = Warn
	}
	if im.WithoutFix == "" {
		im.WithoutFix = Warn
	}
	for k, v := range map[string]string{"images.not_checked_yet": im.NotCheckedYet, "images.without_fix": im.WithoutFix} {
		if !slices.Contains(actions, v) {
			bad("%s must be off, warn or block, not %q", k, v)
		}
	}
	// Both only matter where the rule blocks. Alone they would look like a
	// lock and be none.
	exploited := func(rs map[string]string, or string) string {
		if a := rs[RuleExploited]; a != "" {
			return a
		}
		return or
	}
	all := exploited(p.Rules, defaults[RuleExploited])
	if all != Block && !slices.ContainsFunc(p.Namespaces, func(n Namespace) bool { return exploited(n.Rules, all) == Block }) {
		for k, v := range map[string]string{"images.not_checked_yet": im.NotCheckedYet, "images.without_fix": im.WithoutFix} {
			if v == Block {
				bad("%s is block, but the rule %s blocks nowhere; set %s to block as well", k, RuleExploited, RuleExploited)
			}
		}
	}
	names("images.registries", im.Registries...)
	for _, m := range im.Machines {
		if !slices.Contains(kindsOfMachines, m) {
			bad("images.machines: %q is not one of %s", m, strings.Join(kindsOfMachines, ", "))
		}
	}
	for i, s := range im.Signatures {
		at := fmt.Sprintf("images.signatures[%d]", i)
		if len(s.Images) == 0 || len(s.Keys)+len(s.Identities) == 0 {
			bad("%s needs images, and keys or identities", at)
		}
		names(at, s.Images...)
		for j, k := range s.Keys {
			if _, err := parseKey(k); err != nil {
				bad("%s.keys[%d]: %w", at, j, err)
			}
		}
		for j, id := range s.Identities {
			if id.Issuer == "" || id.Subject == "" || strings.Trim(id.Subject, "*") == "" {
				bad("%s.identities[%d] needs an issuer and a subject that is more than *", at, j)
			}
		}
	}
	for i, b := range im.Blocked {
		names(fmt.Sprintf("images.blocked[%d]", i), b.Image)
	}
	for i, d := range p.Deployers {
		at := fmt.Sprintf("who_may_deploy[%d]", i)
		if len(d.Namespaces) == 0 || len(d.Users)+len(d.Groups)+len(d.ServiceAccounts) == 0 {
			bad("%s needs namespaces, and users, groups or service_accounts", at)
		}
		names(at, slices.Concat(d.Namespaces, d.Users, d.Groups, d.ServiceAccounts)...)
	}
	for i, x := range p.Allow {
		at := fmt.Sprintf("allow[%d]", i)
		if len(x.Rules) == 0 || len(x.Namespaces)+len(x.Images) == 0 || x.Reason == "" {
			bad("%s needs rules, namespaces or images, and a reason", at)
		}
		for _, r := range x.Rules {
			if _, ok := defaults[r]; !ok {
				bad("%s: there is no rule %q", at, r)
			}
		}
		if x.Until != "" {
			if _, err := time.Parse(time.DateOnly, x.Until); err != nil {
				bad("%s: until must be a day such as 2026-12-31", at)
			}
		}
		names(at, slices.Concat(x.Namespaces, x.Names, x.Images)...)
	}
	return errors.Join(errs...)
}

// match says whether one of the patterns fits. A * stands for any text, also
// with a slash in it, because image names have slashes.
func match(patterns []string, s string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return fits(p, s) })
}

func fits(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	ok, err := regexp.MatchString("^(?s:"+strings.Join(parts, ".*")+")$", s)
	return err == nil && ok
}

// scope is the policy for one namespace.
type scope struct {
	mode  string
	rules map[string]string
}

func (p *Policy) scope(ns string) scope {
	s := scope{mode: p.Mode, rules: map[string]string{}}
	for r, a := range defaults {
		s.rules[r] = a
	}
	for r, a := range p.Rules {
		s.rules[r] = a
	}
	named := false
	for _, n := range p.Namespaces {
		if !match(n.Names, ns) {
			continue
		}
		if n.Mode != "" {
			s.mode = n.Mode
			named = named || slices.Contains(n.Names, ns)
		}
		for r, a := range n.Rules {
			s.rules[r] = a
		}
	}
	if slices.Contains(system, ns) && s.mode == ModeEnforce && !named {
		s.mode = ModeWatch
	}
	return s
}

// allowed gives the exception that covers this, or nil.
func (p *Policy) allowed(rule, ns, name, image string, now time.Time) *Exception {
	for i := range p.Allow {
		x := &p.Allow[i]
		if !slices.Contains(x.Rules, rule) || len(x.Namespaces) > 0 && !match(x.Namespaces, ns) || len(x.Names) > 0 && !match(x.Names, name) {
			continue
		}
		if len(x.Images) > 0 && (image == "" || !imageFits(x.Images, image)) {
			continue
		}
		if x.Until != "" {
			if day, err := time.Parse(time.DateOnly, x.Until); err != nil || now.After(day.AddDate(0, 0, 1)) {
				continue
			}
		}
		return x
	}
	return nil
}

// kindsOfMachines are the names that images use for them.
var kindsOfMachines = []string{"amd64", "arm64", "arm", "386", "ppc64le", "s390x", "riscv64"}

func (p *Policy) machines() []string {
	if len(p.Images.Machines) == 0 {
		return []string{runtime.GOARCH}
	}
	m := slices.Clone(p.Images.Machines)
	slices.Sort(m)
	return slices.Compact(m)
}

func (p *Policy) pins() bool { return p.Images.Pin == nil || *p.Images.Pin }
