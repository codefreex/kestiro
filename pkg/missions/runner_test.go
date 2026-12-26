// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/autonomy"
)

// fakeRunner is the kind of Runner other work packages test against.
type fakeRunner struct {
	mu      sync.Mutex
	next    int
	running map[string]Spec
}

func (f *fakeRunner) Start(ctx context.Context, spec Spec) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running == nil {
		f.running = map[string]Spec{}
	}
	f.next++
	id := "msn_" + string(rune('0'+f.next))
	f.running[id] = spec
	return id, nil
}

func (f *fakeRunner) Stop(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.running[id]; !ok {
		return ErrUnknownMission
	}
	return nil
}

// The interface is frozen: this fails to compile if Runner changes.
var _ Runner = (*fakeRunner)(nil)

// TestRunner_FrozenSignatures pins the method set of Runner, so a change
// to it is a visible, reviewed edit of this test (and an ADR), not a side
// effect.
func TestRunner_FrozenSignatures(t *testing.T) {
	rt := reflect.TypeOf((*Runner)(nil)).Elem()
	want := map[string]string{
		"Start": "func(context.Context, missions.Spec) (string, error)",
		"Stop":  "func(string) error",
	}
	if rt.NumMethod() != len(want) {
		t.Fatalf("Runner has %d methods, want %d", rt.NumMethod(), len(want))
	}
	for i := 0; i < rt.NumMethod(); i++ {
		m := rt.Method(i)
		if got := m.Type.String(); got != want[m.Name] {
			t.Errorf("Runner.%s is %s, want %s", m.Name, got, want[m.Name])
		}
	}
}

// TestSpec_FrozenFields pins the fields of Spec and their JSON names.
// Adding an optional field is allowed (update this list); renaming or
// removing one is not.
func TestSpec_FrozenFields(t *testing.T) {
	want := []string{
		"Prompt prompt", "Skills skills,omitempty", "Extensions extensions,omitempty",
		"Scope scope", "Ceiling max_level", "Budget budget", "GuardPolicy guard_policy",
		"Trigger trigger", "Caps caps,omitempty",
	}
	st := reflect.TypeOf(Spec{})
	var got []string
	for i := 0; i < st.NumField(); i++ {
		f := st.Field(i)
		got = append(got, f.Name+" "+f.Tag.Get("json"))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Spec fields changed:\n got %v\nwant %v", got, want)
	}
}

func validSpec() Spec {
	return Spec{
		Prompt:      "find auth bugs in ./demo and verify them",
		Skills:      []SkillRef{{ID: "auth-review", Version: "1.2.0"}},
		Extensions:  []ExtensionRef{{ID: "issue-tracker", Version: "abc123", Tools: []string{"search"}}},
		Scope:       Scope{ProjectID: "prj_1", Paths: []string{"demo"}, Environment: "lab"},
		Ceiling:     autonomy.AskFirst,
		Budget:      Budget{MaxUSD: 2, MaxTurns: 20, MaxToolCalls: 50, MaxDuration: 10 * time.Minute},
		GuardPolicy: PolicyRef{ID: "local", Version: 3},
		Trigger:     Trigger{Kind: TriggerPerson, Actor: "owner"},
	}
}

func TestSpec_Validate(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Spec)
		ok     bool
	}{
		{"complete spec", func(*Spec) {}, true},
		{"minimal spec", func(s *Spec) {
			*s = Spec{Prompt: "p", Scope: Scope{ProjectID: "x"}, GuardPolicy: PolicyRef{ID: "local"}}
		}, true},
		{"empty prompt", func(s *Spec) { s.Prompt = "  " }, false},
		{"no project", func(s *Spec) { s.Scope.ProjectID = "" }, false},
		{"ceiling below range", func(s *Spec) { s.Ceiling = -1 }, false},
		{"ceiling above range", func(s *Spec) { s.Ceiling = 5 }, false},
		{"no policy", func(s *Spec) { s.GuardPolicy.ID = "" }, false},
		{"negative policy version", func(s *Spec) { s.GuardPolicy.Version = -1 }, false},
		{"negative money cap", func(s *Spec) { s.Budget.MaxUSD = -0.01 }, false},
		{"negative turns", func(s *Spec) { s.Budget.MaxTurns = -1 }, false},
		{"negative tool calls", func(s *Spec) { s.Budget.MaxToolCalls = -1 }, false},
		{"negative duration", func(s *Spec) { s.Budget.MaxDuration = -time.Second }, false},
		{"unknown environment", func(s *Spec) { s.Scope.Environment = "prod" }, false},
		{"unknown trigger", func(s *Spec) { s.Trigger.Kind = "cron" }, false},
		{"negative cap on changes", func(s *Spec) { s.Caps = &Caps{PullRequests: -1} }, false},
		{"skill without id", func(s *Spec) { s.Skills = append(s.Skills, SkillRef{}) }, false},
		{"extension without id", func(s *Spec) { s.Extensions = append(s.Extensions, ExtensionRef{}) }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := validSpec()
			c.change(&s)
			err := s.Validate()
			if c.ok && err != nil {
				t.Fatalf("want valid, got %v", err)
			}
			if !c.ok && !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("want ErrInvalidSpec, got %v", err)
			}
		})
	}
}

func TestFakeRunner_Contract(t *testing.T) {
	var r Runner = &fakeRunner{}
	if _, err := r.Start(context.Background(), Spec{}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("Start with an empty spec: want ErrInvalidSpec, got %v", err)
	}
	id, err := r.Start(context.Background(), validSpec())
	if err != nil || id == "" {
		t.Fatalf("Start: id %q, err %v", id, err)
	}
	if err := r.Stop(id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := r.Stop("msn_never"); !errors.Is(err, ErrUnknownMission) {
		t.Fatalf("Stop of an unknown id: want ErrUnknownMission, got %v", err)
	}
}
