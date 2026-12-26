// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

// Trigger says which events start a playbook.
type Trigger struct {
	Events      []string          `yaml:"events" json:"events"`                                     // event types, e.g. guard.blocked
	MinSeverity string            `yaml:"min_severity,omitempty" json:"min_severity,omitempty"`     // critical, high, ...
	Match       map[string]string `yaml:"match,omitempty" json:"match,omitempty"`                   // data field equals value
	MinConf     float64           `yaml:"min_confidence,omitempty" json:"min_confidence,omitempty"` // 0..1
}

// Step is one response in a playbook.
type Step struct {
	Action  string            `yaml:"action" json:"action"`
	Adapter string            `yaml:"adapter" json:"adapter"`
	Target  string            `yaml:"target" json:"target"` // may use {{event.<field>}}
	TTL     string            `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	Level   string            `yaml:"level,omitempty" json:"level,omitempty"` // defaults to the playbook level
	Params  map[string]string `yaml:"params,omitempty" json:"params,omitempty"`
}

// ProductionRaise records an owner's decision to let a playbook act on
// production above Ask first. It needs a reason and a signed safety replay.
type ProductionRaise struct {
	Reason       string `yaml:"reason" json:"reason"`
	ApprovedBy   string `yaml:"approved_by" json:"approved_by"`
	ReplayReport string `yaml:"replay_report" json:"replay_report"` // folder of a signed safety replay
}

// Playbook is a named response plan, written by people in YAML.
type Playbook struct {
	Name        string           `yaml:"name" json:"name"`
	Description string           `yaml:"description,omitempty" json:"description,omitempty"`
	Env         string           `yaml:"environment,omitempty" json:"environment,omitempty"` // lab, staging, production (default)
	Level       string           `yaml:"level" json:"level"`
	Trigger     Trigger          `yaml:"trigger" json:"trigger"`
	Steps       []Step           `yaml:"steps" json:"steps"`
	PreApproved []string         `yaml:"preapproved_critical_systems,omitempty" json:"preapproved_critical_systems,omitempty"`
	Raise       *ProductionRaise `yaml:"production_raise,omitempty" json:"production_raise,omitempty"`
	Source      string           `yaml:"-" json:"source,omitempty"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
var tmplRe = regexp.MustCompile(`\{\{\s*event\.([A-Za-z0-9_.-]+)\s*\}\}`)

// ParsePlaybook reads one playbook and checks it.
func ParsePlaybook(data []byte) (*Playbook, error) {
	var p Playbook
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("read playbook: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks names, levels, actions, adapters and time limits.
func (p *Playbook) Validate() error {
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("playbook name %q must be lower case letters, digits and dashes", p.Name)
	}
	if _, err := ParseLevel(p.Level); err != nil {
		return fmt.Errorf("playbook %s: %w", p.Name, err)
	}
	switch strings.ToLower(p.Env) {
	case "", "lab", "staging", "production":
	default:
		return fmt.Errorf("playbook %s: environment must be lab, staging or production", p.Name)
	}
	if len(p.Trigger.Events) == 0 {
		return fmt.Errorf("playbook %s: trigger.events is empty", p.Name)
	}
	if p.Trigger.MinSeverity != "" {
		if _, err := core.ParseSeverity(p.Trigger.MinSeverity); err != nil {
			return fmt.Errorf("playbook %s: %w", p.Name, err)
		}
	}
	if len(p.Steps) == 0 {
		return fmt.Errorf("playbook %s has no steps", p.Name)
	}
	for i, s := range p.Steps {
		spec, ok := Spec(s.Action)
		if !ok {
			return fmt.Errorf("playbook %s step %d: unknown action %q", p.Name, i+1, s.Action)
		}
		if s.Adapter == "" {
			return fmt.Errorf("playbook %s step %d: adapter is missing", p.Name, i+1)
		}
		if !AdapterSupports(s.Adapter, s.Action) {
			return fmt.Errorf("playbook %s step %d: the %s connector cannot %s", p.Name, i+1, s.Adapter, strings.ToLower(spec.Title))
		}
		if strings.TrimSpace(s.Target) == "" {
			return fmt.Errorf("playbook %s step %d: target is missing", p.Name, i+1)
		}
		if s.Level != "" {
			if _, err := ParseLevel(s.Level); err != nil {
				return fmt.Errorf("playbook %s step %d: %w", p.Name, i+1, err)
			}
		}
		if s.TTL != "" {
			d, err := time.ParseDuration(s.TTL)
			if err != nil || d <= 0 {
				return fmt.Errorf("playbook %s step %d: ttl %q is not a duration like 24h", p.Name, i+1, s.TTL)
			}
		}
	}
	if p.Raise != nil && (strings.TrimSpace(p.Raise.Reason) == "" || strings.TrimSpace(p.Raise.ApprovedBy) == "" || p.Raise.ReplayReport == "") {
		return fmt.Errorf("playbook %s: production_raise needs a reason, the approver and a signed safety replay", p.Name)
	}
	return nil
}

// LoadPlaybooks reads every *.yaml and *.yml file in dir.
func LoadPlaybooks(dir string) ([]*Playbook, error) {
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read playbooks: %w", err)
	}
	var out []*Playbook
	names := map[string]string{}
	for _, e := range ents {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		pb, err := ParsePlaybook(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if prev, dup := names[pb.Name]; dup {
			return nil, fmt.Errorf("playbook %s is defined in both %s and %s", pb.Name, prev, e.Name())
		}
		names[pb.Name] = e.Name()
		pb.Source = p
		out = append(out, pb)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Event is one past or live security event a playbook may react to.
type Event struct {
	Time       time.Time         `json:"time"`
	Type       string            `json:"type"`
	Severity   string            `json:"severity,omitempty"`
	Confidence float64           `json:"confidence,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
	// Label, in replay data, says what a person later decided the event
	// was: "malicious" or "benign". Benign events that would trigger an
	// automatic action count as false actions.
	Label string `json:"label,omitempty"`
}

// ReadEvents reads JSON Lines (one event per line).
func ReadEvents(data []byte) ([]Event, error) {
	var out []Event
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("event on line %d: %w", n, err)
		}
		if e.Type == "" || e.Time.IsZero() {
			return nil, fmt.Errorf("event on line %d needs a time and a type", n)
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, sc.Err()
}

// Matches reports whether an event starts the playbook.
func (p *Playbook) Matches(e Event) bool {
	ok := false
	for _, t := range p.Trigger.Events {
		if t == e.Type || (strings.HasSuffix(t, ".*") && strings.HasPrefix(e.Type, strings.TrimSuffix(t, "*"))) {
			ok = true
		}
	}
	if !ok {
		return false
	}
	if p.Trigger.MinSeverity != "" {
		min, _ := core.ParseSeverity(p.Trigger.MinSeverity)
		sev, err := core.ParseSeverity(e.Severity)
		if err != nil || sev.Rank() < min.Rank() {
			return false
		}
	}
	if p.Trigger.MinConf > 0 && e.Confidence < p.Trigger.MinConf {
		return false
	}
	for k, v := range p.Trigger.Match {
		if e.Data[k] != v {
			return false
		}
	}
	return true
}

// ResolveTarget fills {{event.<field>}} from the event. A missing field is
// an error, so a step never acts on an empty or partial target.
func ResolveTarget(tmpl string, e Event) (string, error) {
	var missing []string
	out := tmplRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		k := tmplRe.FindStringSubmatch(m)[1]
		v, ok := e.Data[k]
		if !ok || strings.TrimSpace(v) == "" {
			missing = append(missing, k)
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("the event has no %s", strings.Join(missing, ", "))
	}
	return strings.TrimSpace(out), nil
}

// ContentHash identifies the playbook's behaviour: everything except the
// production raise block (which points at the replay) and the file path.
// A safety replay records it, so a raise is accepted only for the exact
// playbook that was replayed.
func (p *Playbook) ContentHash() string {
	c := *p
	c.Raise, c.Source = nil, ""
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// StepLevel is the level requested for a step.
func (p *Playbook) StepLevel(s Step) Level {
	if s.Level != "" {
		l, _ := ParseLevel(s.Level)
		return l
	}
	l, _ := ParseLevel(p.Level)
	return l
}

// StepTTL parses the step's time limit (0 when unset).
func StepTTL(s Step) time.Duration {
	d, _ := time.ParseDuration(s.TTL)
	return d
}

// IsPreApproved reports whether the playbook is pre-approved for a system.
func (p *Playbook) IsPreApproved(system string) bool {
	for _, s := range p.PreApproved {
		if strings.EqualFold(s, system) {
			return true
		}
	}
	return false
}
