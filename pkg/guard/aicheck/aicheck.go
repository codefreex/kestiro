// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package aicheck connects Guard's optional AI check (detect.AICheck) to the
// model the owner chose in guard.ai_check. It is off by default.
//
// The question goes through the model router, so secrets are masked before
// anything leaves this computer, budgets apply, and --offline allows only
// local models.
package aicheck

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// Task is the name the check's cost is recorded under.
const Task = "guard"

// The answer is one word. The room is for models that think first.
const maxTokens = 1000

// logEvery limits how often failed checks are written to the log.
const logEvery = time.Minute

// Completer is the part of the model router the check uses.
type Completer interface {
	Complete(ctx context.Context, req router.Request) (*router.Result, error)
}

// Options build a Checker.
type Options struct {
	Settings config.AICheck
	Model    Completer
	// Team is the budget team, when the owner uses team budgets.
	Team string
	// Logf receives failures. Tool results are never logged.
	Logf func(string, ...any)
}

// Checker implements engine.ResultChecker.
type Checker struct {
	o       Options
	timeout time.Duration
	// plain is set once the model has refused the extra options.
	plain atomic.Bool

	mu     sync.Mutex
	logged time.Time
}

// New returns the check, or nil when the owner has not turned it on.
func New(o Options) engine.ResultChecker {
	if !o.Settings.Enabled || o.Settings.Model == "" || o.Model == nil {
		return nil
	}
	t := time.Duration(o.Settings.TimeoutSeconds) * time.Second
	if t <= 0 {
		t = config.DefaultAICheckSeconds * time.Second
	}
	return &Checker{o: o, timeout: t}
}

// CheckResult implements engine.ResultChecker.
func (c *Checker) CheckResult(ctx context.Context, call *engine.Call, result []byte) (*detect.Signal, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	sig, err := detect.AICheck(ctx, c.ask, detect.AIInput{Tool: call.Tool, Content: detect.ResultText(result)})
	if err != nil {
		c.log(call.Tool, err)
	}
	return sig, err
}

func (c *Checker) ask(ctx context.Context, system, user string) (string, error) {
	req := router.Request{Task: Task, Model: c.o.Settings.Model, NoFallback: true,
		System: system, Messages: []router.Message{{Role: router.RoleUser, Content: user}},
		MaxTokens: maxTokens, Scope: budget.Scope{Team: c.o.Team, Task: Task}}
	plain := c.plain.Load()
	if !plain {
		// The same text should get the same answer, and thinking first makes
		// this question slower and, as measured, less accurate.
		req.Temperature, req.Quick = new(float64), true
	}
	res, err := c.o.Model.Complete(ctx, req)
	if e, ok := router.AsError(err); ok && e.Kind == router.KindBadRequest && !plain {
		// Some models take no such options. Ask without them from now on.
		req.Temperature, req.Quick = nil, false
		if res, err = c.o.Model.Complete(ctx, req); err == nil {
			c.plain.Store(true)
		}
	}
	if err != nil {
		return "", err
	}
	return res.Text, nil
}

func (c *Checker) log(tool string, err error) {
	if c.o.Logf == nil {
		return
	}
	c.mu.Lock()
	quiet := time.Since(c.logged) < logEvery
	if !quiet {
		c.logged = time.Now()
	}
	c.mu.Unlock()
	if quiet {
		return
	}
	why := err.Error()
	if errors.Is(err, context.DeadlineExceeded) {
		why = fmt.Sprintf("no answer within %s", c.timeout)
	}
	c.o.Logf("the AI check could not check a result of %s: %s. Guard's rules still applied.", tool, strings.TrimSuffix(why, "."))
}
