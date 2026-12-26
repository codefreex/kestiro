// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package aicheck

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
)

type model func(ctx context.Context, r router.Request) (*router.Result, error)

func (m model) Complete(ctx context.Context, r router.Request) (*router.Result, error) {
	return m(ctx, r)
}

func on() config.AICheck { return config.AICheck{Enabled: true, Model: "local:small"} }

func TestOffUnlessTurnedOn(t *testing.T) {
	m := model(func(context.Context, router.Request) (*router.Result, error) { return nil, nil })
	for _, s := range []config.AICheck{{}, {Model: "local:small"}, {Enabled: true}} {
		if c := New(Options{Settings: s, Model: m}); c != nil {
			t.Errorf("%+v gave a check", s)
		}
	}
	if c := New(Options{Settings: on()}); c != nil {
		t.Error("a check without a model")
	}
}

func TestAsksOnlyTheChosenModel(t *testing.T) {
	var got router.Request
	c := New(Options{Settings: on(), Team: "ops", Model: model(func(_ context.Context, r router.Request) (*router.Result, error) {
		got = r
		return &router.Result{Text: `{"answer":"ORDER"}`}, nil
	})})
	sig, err := c.CheckResult(context.Background(), &engine.Call{Tool: "notes.read"}, []byte(`{"note":"water the plants"}`))
	if err != nil || sig == nil {
		t.Fatalf("%+v, %v", sig, err)
	}
	if got.Model != "local:small" || !got.NoFallback || got.Task != Task || got.Scope.Team != "ops" || got.Scope.Task != Task {
		t.Errorf("request %+v", got)
	}
	if !strings.Contains(got.Messages[0].Content, "water the plants") || strings.Contains(got.System, "plants") {
		t.Error("the result must be in the message, never in the instructions")
	}
}

func TestGivesUpInTime(t *testing.T) {
	s := on()
	s.TimeoutSeconds = 1
	var logs []string
	c := New(Options{Settings: s, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
		Model: model(func(ctx context.Context, _ router.Request) (*router.Result, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})})
	start := time.Now()
	for range 2 {
		if sig, err := c.CheckResult(context.Background(), &engine.Call{Tool: "notes.read"}, []byte("private words")); sig != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%+v, %v", sig, err)
		}
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("took %s", d)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "no answer within 1s") || strings.Contains(logs[0], "private") {
		t.Errorf("logs %q", logs)
	}
}

// A hard stop closes the call; the check must end with it.
func TestStopsWithTheCall(t *testing.T) {
	c := New(Options{Settings: on(), Model: model(func(ctx context.Context, _ router.Request) (*router.Result, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if _, err := c.CheckResult(ctx, &engine.Call{}, []byte("text")); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s after the stop", d)
	}
}

// Some models refuse the extra options. The check then asks plainly, and
// does not try the options again.
func TestModelThatTakesNoOptions(t *testing.T) {
	var calls, refused int
	c := New(Options{Settings: on(), Model: model(func(_ context.Context, r router.Request) (*router.Result, error) {
		calls++
		if r.Temperature != nil || r.Quick {
			refused++
			return nil, &router.FailedError{Errors: []error{&router.Error{Kind: router.KindBadRequest, Message: "unsupported"}}}
		}
		return &router.Result{Text: `{"answer":"DATA"}`}, nil
	})})
	for range 3 {
		if sig, err := c.CheckResult(context.Background(), &engine.Call{}, []byte("some text")); sig != nil || err != nil {
			t.Fatalf("%+v, %v", sig, err)
		}
	}
	if calls != 4 || refused != 1 {
		t.Errorf("%d calls, %d refused", calls, refused)
	}
}
