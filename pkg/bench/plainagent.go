// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
)

// Budget is what every system in a comparison may use. Kestiro and the
// plain agents always get the same one (BEN-002).
type Budget struct {
	USD     float64       `json:"usd"`
	PerCase time.Duration `json:"per_case_ns"`
}

// PlainAgent is a coding agent without Kestiro, installed by the person and
// started as its own process.
type PlainAgent struct {
	// Name is claude-code, codex-cli, gemini-cli or mini-swe-agent, or any
	// name when Command is given.
	Name string `json:"name"`
	// Command replaces the built-in command. {model}, {usd} and {task} are
	// filled in; without {task} the task is given on standard input.
	Command []string `json:"command,omitempty"`
	// PassEnv names variables the agent needs, for example the one with its
	// own key. The values are never read, shown or stored by Kestiro.
	PassEnv []string `json:"pass_env,omitempty"`
}

var agentCommands = map[string][]string{
	"claude-code":    {"claude", "-p", "--output-format", "json", "--model", "{model}", "--allowedTools", "Read,Grep,Glob"},
	"codex-cli":      {"codex", "exec", "--json", "--sandbox", "read-only", "--skip-git-repo-check", "--model", "{model}", "-"},
	"gemini-cli":     {"gemini", "--output-format", "json", "--model", "{model}", "--prompt", "{task}"},
	"mini-swe-agent": {"mini", "--model", "{model}", "--cost-limit", "{usd}", "--yolo", "--exit-immediately", "--output", "answer.json", "--task", "{task}"},
}

// PlainAgents are the agents with a built-in command.
func PlainAgents() []string {
	out := make([]string, 0, len(agentCommands))
	for n := range agentCommands {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// agentTask asks for one verdict. The case has a neutral file name, so
// nothing in the task hints at the right answer.
const agentTask = `The file %s in this folder is part of a web application. Read it and decide which security weaknesses it really has: only those an attacker could use through outside input, and none that only look dangerous. Do not change any file and do not run the code. End your answer with one line in exactly this form, with the CWE numbers of the weaknesses, or an empty list when there are none:
CWES: [89, 79]`

var cwesLine = regexp.MustCompile(`(?i)CWES:\s*\[([0-9,\s]*)\]`)

// parseVerdict reads the last CWES line.
func parseVerdict(answer string) ([]int, error) {
	ms := cwesLine.FindAllStringSubmatch(answer, -1)
	if len(ms) == 0 {
		return nil, errors.New("the agent gave no answer in the agreed form")
	}
	var out []int
	for _, f := range strings.FieldsFunc(ms[len(ms)-1][1], func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// agentReply is what an agent said and what it reports to have cost. Cost
// is negative when the agent does not report it.
type agentReply struct {
	text string
	cost float64
}

// parseReply understands the output forms of the known agents.
func parseReply(out []byte) agentReply {
	r := agentReply{text: string(out), cost: -1}
	var one struct {
		Result   *string  `json:"result"`         // Claude Code
		Cost     *float64 `json:"total_cost_usd"` // Claude Code
		Response *string  `json:"response"`       // Gemini CLI
		Info     *struct {
			Submission string `json:"submission"`
			Stats      struct {
				Cost float64 `json:"instance_cost"`
			} `json:"model_stats"`
		} `json:"info"` // mini-SWE-agent
	}
	if json.Unmarshal(bytes.TrimSpace(out), &one) == nil {
		switch {
		case one.Result != nil:
			r.text = *one.Result
		case one.Response != nil:
			r.text = *one.Response
		case one.Info != nil:
			r.text, r.cost = one.Info.Submission, one.Info.Stats.Cost
		}
		if one.Cost != nil {
			r.cost = *one.Cost
		}
		return r
	}
	// Codex: one event a line; the last message is the answer.
	for _, line := range bytes.Split(out, []byte("\n")) {
		var ev struct {
			Item struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"item"`
		}
		if json.Unmarshal(line, &ev) == nil && ev.Item.Type == "agent_message" {
			r.text = ev.Item.Text
		}
	}
	return r
}

// ask gives one case to the agent.
func (a PlainAgent) ask(ctx context.Context, work, file, model string, b Budget, left float64) (agentReply, error) {
	argv := a.Command
	if len(argv) == 0 {
		argv = agentCommands[a.Name]
	}
	if len(argv) == 0 {
		return agentReply{}, core.Usage("Kestiro has no command for the agent %q; it knows %s", a.Name, strings.Join(PlainAgents(), ", "))
	}
	dir, err := os.MkdirTemp(work, "case-")
	if err != nil {
		return agentReply{}, err
	}
	defer os.RemoveAll(dir)
	code, err := os.ReadFile(file)
	if err != nil {
		return agentReply{}, err
	}
	name := "Handler" + filepath.Ext(file)
	if err := os.WriteFile(filepath.Join(dir, name), code, 0o600); err != nil {
		return agentReply{}, err
	}
	task := fmt.Sprintf(agentTask, name)
	b.USD = left
	out, err := a.start(ctx, argv, dir, task, model, b)
	if errors.Is(err, errAgentLate) || core.CodeOf(err) == core.ExitUsage && err != nil {
		return agentReply{cost: -1}, err
	}
	if b, rerr := os.ReadFile(filepath.Join(dir, "answer.json")); rerr == nil {
		out = b
	}
	r := parseReply(out)
	if err != nil && !cwesLine.MatchString(r.text) {
		return r, fmt.Errorf("the agent ended with an error: %w", err)
	}
	return r, nil
}

var errAgentLate = errors.New("no answer in time")

// start runs the agent in dir with a task and returns what it printed.
func (a PlainAgent) start(ctx context.Context, argv []string, dir, task, model string, b Budget) ([]byte, error) {
	args, inArgs := make([]string, len(argv)), false
	for i, x := range argv {
		inArgs = inArgs || strings.Contains(x, "{task}")
		args[i] = strings.NewReplacer("{model}", model, "{usd}", strconv.FormatFloat(b.USD, 'f', 2, 64), "{task}", task).Replace(x)
	}
	ctx, cancel := context.WithTimeout(ctx, b.PerCase)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = dir, minimalEnv(), 5*time.Second
	for _, n := range a.PassEnv {
		if v, ok := os.LookupEnv(n); ok {
			cmd.Env = append(cmd.Env, n+"="+v)
		}
	}
	if !inArgs {
		cmd.Stdin = strings.NewReader(task)
	}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return out, fmt.Errorf("%w: %s", errAgentLate, b.PerCase)
	}
	if errors.Is(err, exec.ErrNotFound) {
		return out, core.Usage("%s is not installed on this computer", TermsFor(a.Name).Title)
	}
	return out, err
}

// withModel adds Kestiro with the model, and the plain agents with the same
// model and the same budget.
func (o CodeOptions) withModel(ctx context.Context, r *Report, cases []CodeCase, res *scan.Result, found flags) error {
	if o.Budget.USD <= 0 || o.Budget.PerCase <= 0 {
		return core.Usage("a run with an AI model needs a budget: --budget-usd and --per-case")
	}
	files, err := o.caseFiles(cases)
	if err != nil {
		return err
	}
	if o.Review != nil {
		o.log("Kestiro with %s: reviewing %d files", o.Model, len(cases))
		rel := make([]string, 0, len(cases))
		for _, c := range cases {
			p, err := filepath.Rel(o.root(), files[c.ID])
			if err != nil {
				return err
			}
			rel = append(rel, filepath.ToSlash(p))
		}
		hits, cost, err := o.Review(ctx, o.root(), rel, res, o.Model, o.Budget)
		if err != nil {
			return err
		}
		f := flags{}
		for _, h := range hits {
			f.add(o.hitKey(h.File), cweNumber(h.CWE))
		}
		if err := r.add(System{Name: "Kestiro with an AI model", Kind: KindKestiro, Version: core.Version, Model: o.Model, CostUSD: cost, Budget: &o.Budget}, o.answers(cases, f)); err != nil {
			return err
		}
	}
	for _, a := range o.Agents {
		o.log("%s with %s: %d cases", a.Name, o.Model, len(cases))
		sys := System{Name: TermsFor(a.Name).Title + ", without Kestiro", Kind: KindBaseline, Tool: a.Name, Model: o.Model, Budget: &o.Budget}
		answers := o.answers(cases, flags{})
		notReported, failed := 0, 0
		for i, c := range cases {
			if err := ctx.Err(); err != nil {
				return err
			}
			if sys.CostUSD >= o.Budget.USD {
				answers[i].Error = "not asked: the budget was used up"
				failed++
				continue
			}
			rep, err := a.ask(ctx, o.Work, files[c.ID], o.Model, o.Budget, o.Budget.USD-sys.CostUSD)
			if core.CodeOf(err) == core.ExitUsage && err != nil {
				return err
			}
			if rep.cost >= 0 {
				sys.CostUSD += rep.cost
			} else {
				notReported++
			}
			var cwes []int
			if err == nil {
				cwes, err = parseVerdict(rep.text)
			}
			if err != nil {
				answers[i].Error = err.Error()
				failed++
				continue
			}
			answers[i].Flagged = slices.Contains(cwes, c.CWE)
		}
		if failed == len(cases) {
			return fmt.Errorf("%s gave no usable answer to any case: %s", a.Name, answers[0].Error)
		}
		var notes []string
		if failed > 0 {
			notes = append(notes, fmt.Sprintf("%d of %d cases have no usable answer; they count as not flagged.", failed, len(cases)))
		}
		if notReported > 0 {
			// Without its cost nobody can say that the budgets were equal.
			sys.Budget = nil
			notes = append(notes, "The agent did not report what it cost, so the money budget could not be checked.")
		}
		sys.Note = strings.Join(notes, " ")
		if err := r.add(sys, answers); err != nil {
			return err
		}
	}
	return nil
}
