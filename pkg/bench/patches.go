// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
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
	"github.com/codefreex/kestiro/pkg/safegit"
)

func init() { scorers["patcheval"], scorers["swe"] = scorePatches, scorePatches }

// PatchEval (github.com/bytedance/PatchEval, Apache-2.0) and SWE-bench
// (github.com/SWE-bench/SWE-bench, MIT) give real projects with a known flaw
// or bug and check a patch with the project's own tests in Docker. Kestiro
// and plain agents write the patches here; the suite's own program scores
// them, so nothing about the score is made by Kestiro.

// PatchTask is one project to repair.
type PatchTask struct {
	ID   string
	Repo string // owner/name
	// Commit is the state to repair. When Before is set, it is the commit
	// that repaired it, and the one before it is meant.
	Commit string
	Before bool
	// Text says what is wrong, in the words of the suite.
	Text string
	CWE  string
	Lang string
}

// Repairer changes the project in dir and returns what it cost. The change is
// read from the folder afterwards.
type Repairer func(ctx context.Context, t PatchTask, dir, model string, b Budget) (usd float64, err error)

// PatchOptions of a run.
type PatchOptions struct {
	// Suite is patcheval or swe.
	Suite string
	// Path is a checkout of PatchEval, or the SWE-bench tasks in one .json or
	// .jsonl file.
	Path string
	// Repos holds a local copy (git clone) of every project, named
	// owner__name.
	Repos string
	// Python runs the suite's own scorer.
	Python string
	Sample int
	Seed   int64
	Model  string
	Budget Budget
	// Repair is Kestiro, Agents are the baselines.
	Repair Repairer
	Agents []PlainAgent
	Work   string
	Log    func(string)
}

// PatchOutcome is one task for one system.
type PatchOutcome struct {
	ID   string `json:"id"`
	Lang string `json:"language,omitempty"`
	// Patched says that a change was made, Solved that the suite's own tests
	// accepted it.
	Patched bool   `json:"patched"`
	Solved  bool   `json:"solved"`
	Error   string `json:"error,omitempty"`
}

var (
	fixCommit = regexp.MustCompile(`/commits?/([0-9a-f]{7,40})`)
	repoName  = regexp.MustCompile(`^(?:https?://github\.com/)?([\w.\-]+/[\w.\-]+?)(?:\.git)?/?$`)
	cveID     = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	taskID    = regexp.MustCompile(`^[\w][\w.\-]*$`)
	cweID     = regexp.MustCompile(`CWE-\d+`)
)

const patchEvalData = "patcheval/datasets/patcheval_verified.json"

func (o PatchOptions) dataFile() string {
	if o.Suite == "patcheval" {
		return filepath.Join(o.Path, filepath.FromSlash(patchEvalData))
	}
	return o.Path
}

func (o PatchOptions) tasks() ([]PatchTask, DataPin, error) {
	file := o.dataFile()
	b, err := os.ReadFile(file)
	if err != nil {
		if o.Suite == "patcheval" {
			return nil, DataPin{}, core.Usage("%s holds no %s; get PatchEval from github.com/bytedance/PatchEval and name its folder with --path", o.Path, patchEvalData)
		}
		return nil, DataPin{}, core.Usage("name the SWE-bench Verified tasks, saved as one .json or .jsonl file, with --path: %v", err)
	}
	pin := DataPin{Name: filepath.Base(file), SHA256: hash(b)}
	var rows []map[string]json.RawMessage
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		err = json.Unmarshal(t, &rows)
	} else {
		d := json.NewDecoder(bytes.NewReader(t))
		for d.More() && err == nil {
			var r map[string]json.RawMessage
			err = d.Decode(&r)
			rows = append(rows, r)
		}
	}
	if err != nil {
		return nil, pin, core.Usage("%s cannot be read: %v", file, err)
	}
	var out []PatchTask
	for i, r := range rows {
		get := func(k string) string {
			if len(r[k]) == 0 || string(r[k]) == "null" {
				return ""
			}
			return strings.TrimSpace(plainText(r[k]))
		}
		t := PatchTask{ID: get("instance_id"), Repo: get("repo"), Commit: get("base_commit"), Text: get("problem_statement"), Lang: "Python"}
		if o.Suite == "patcheval" {
			t = PatchTask{ID: get("cve_id"), Repo: get("repo"), Text: get("cve_description"), CWE: cweID.FindString(get("cwe_info")), Lang: get("programming_language"), Before: true}
			// A repair in several commits has no single state before it here.
			var at []string
			for _, m := range fixCommit.FindAllStringSubmatch(get("patch_url"), -1) {
				if !slices.Contains(at, m[1]) {
					at = append(at, m[1])
				}
			}
			if len(at) == 1 {
				t.Commit = at[0]
			}
		}
		m := repoName.FindStringSubmatch(t.Repo)
		if !taskID.MatchString(t.ID) || m == nil || t.Text == "" {
			return nil, pin, core.Usage("%s: task %d has not the form of a %s task", file, i+1, suiteTitle(o.Suite))
		}
		t.Repo = m[1]
		out = append(out, t)
	}
	if out = sample(out, o.Sample, o.Seed); len(out) == 0 {
		return nil, pin, core.Usage("%s holds no tasks", file)
	}
	return out, pin, nil
}

func suiteTitle(name string) string {
	s, _ := SuiteByName(name)
	return s.Title
}

// source finds the copy of the project and the commit to start from.
func (o PatchOptions) source(ctx context.Context, t PatchTask) (src, rev string, err error) {
	if t.Commit == "" {
		return "", "", errors.New("the suite names no single commit to start from")
	}
	owner, name, _ := strings.Cut(t.Repo, "/")
	for _, p := range []string{owner + "__" + name, owner + "__" + name + ".git", filepath.Join(owner, name)} {
		if st, err := os.Stat(filepath.Join(o.Repos, p)); err == nil && st.IsDir() {
			src = filepath.Join(o.Repos, p)
			break
		}
	}
	if src == "" {
		return "", "", fmt.Errorf("there is no copy of %s in %s", t.Repo, o.Repos)
	}
	rev = t.Commit
	if t.Before {
		rev += "^1"
	}
	if rev, err = safegit.Text(ctx, src, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}"); err != nil {
		return "", "", fmt.Errorf("the copy of %s does not hold the commit of this task", t.Repo)
	}
	src, err = filepath.Abs(src)
	return src, rev, err
}

// checkout puts the project, as it was before the repair, into a new folder.
// It gets a history of one commit: the real one holds the answer.
func (o PatchOptions) checkout(ctx context.Context, t PatchTask, dir string) error {
	src, rev, err := o.source(ctx, t)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	git := func(args ...string) error {
		// The copy is on this computer, so files are the only way in.
		_, err := safegit.Output(ctx, dir, []string{"GIT_ALLOW_PROTOCOL=file", "GIT_AUTHOR_NAME=benchmark", "GIT_AUTHOR_EMAIL=benchmark@localhost",
			"GIT_COMMITTER_NAME=benchmark", "GIT_COMMITTER_EMAIL=benchmark@localhost"}, args...)
		return err
	}
	steps := [][]string{{"init", "-q"}, {"config", "core.autocrlf", "false"}, {"fetch", "-q", "--no-tags", "--update-shallow", "--depth=1", src, rev}, {"checkout", "-q", "--detach", "FETCH_HEAD"}, nil,
		{"init", "-q", "-b", "main"}, {"config", "core.autocrlf", "false"}, {"add", "-A", "-f"}, {"commit", "-q", "--allow-empty", "-m", "Project"}}
	for _, a := range steps {
		if a == nil {
			err = removeAll(filepath.Join(dir, ".git"))
		} else {
			err = git(a...)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// removeAll also removes the read-only files that Git writes on Windows.
func removeAll(dir string) error {
	_ = filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() && e.Type().IsRegular() {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// change is the patch that a system made in dir.
func change(ctx context.Context, dir string) (string, error) {
	if _, err := safegit.Text(ctx, dir, "add", "-A"); err != nil {
		return "", err
	}
	b, err := safegit.Output(ctx, dir, nil, "diff", "--cached", "--no-color", "--no-ext-diff", "--no-renames", "main")
	return string(b), err
}

const repairTask = `This folder holds the source code of a project. It has this problem:

%s

Change the source code so that the problem is gone and everything else goes on working. Keep the change small. Do not change or add tests.`

// Repair lets a plain agent change the project in dir.
func (a PlainAgent) repair(ctx context.Context, t PatchTask, dir, model string, b Budget) (float64, error) {
	argv := a.Command
	if len(argv) == 0 {
		argv = repairCommands[a.Name]
	}
	if len(argv) == 0 {
		return 0, core.Usage("Kestiro has no command for the agent %q; it knows %s", a.Name, strings.Join(PlainAgents(), ", "))
	}
	out, err := a.start(ctx, argv, dir, fmt.Sprintf(repairTask, t.Text), model, b)
	// mini-SWE-agent writes its answer into the folder.
	if j, rerr := os.ReadFile(filepath.Join(dir, "answer.json")); rerr == nil && a.Name == "mini-swe-agent" {
		out = j
		_ = os.Remove(filepath.Join(dir, "answer.json"))
	}
	return parseReply(out).cost, err
}

// repairCommands are agentCommands that may change files in the folder.
var repairCommands = map[string][]string{
	"claude-code":    {"claude", "-p", "--output-format", "json", "--model", "{model}", "--allowedTools", "Read,Grep,Glob,Edit,Write"},
	"codex-cli":      {"codex", "exec", "--json", "--sandbox", "workspace-write", "--skip-git-repo-check", "--model", "{model}", "-"},
	"gemini-cli":     {"gemini", "--output-format", "json", "--approval-mode", "auto_edit", "--model", "{model}", "--prompt", "{task}"},
	"mini-swe-agent": agentCommands["mini-swe-agent"],
}

// RunPatches lets Kestiro and the plain agents repair the same projects and
// has the suite score the patches.
func RunPatches(ctx context.Context, o PatchOptions) (*Report, error) {
	title := suiteTitle(o.Suite)
	if o.Repair == nil && len(o.Agents) == 0 || o.Model == "" || o.Model == "none" {
		return nil, core.Usage("%s needs an AI model: --model <provider:model>", title)
	}
	if o.Budget.USD <= 0 || o.Budget.PerCase <= 0 {
		return nil, core.Usage("a run with an AI model needs a budget: --budget and --per-case")
	}
	if o.Repos == "" {
		return nil, core.Usage("name the folder that holds a copy of every project (git clone, named owner__name) with --repos")
	}
	if o.Python == "" {
		return nil, core.Usage("%s scores the patches with its own Python program. Name the Python it is installed in with --python", title)
	}
	tasks, pin, err := o.tasks()
	if err != nil {
		return nil, err
	}
	opts := map[string]string{}
	if o.Sample > 0 {
		opts["cases"] = strconv.Itoa(o.Sample)
	}
	r := newReport(Pin{Suite: o.Suite, Version: "1", Seed: o.Seed, Data: []DataPin{pin}, Options: opts, Model: o.Model, BudgetUSD: o.Budget.USD, TimeLimit: o.Budget.PerCase})
	// Before anything is spent: which projects can be prepared at all.
	missing, why := 0, error(nil)
	for _, t := range tasks {
		if _, _, err := o.source(ctx, t); err != nil {
			missing, why = missing+1, err
		}
	}
	if missing == len(tasks) {
		return nil, core.Usage("no project can be prepared: %v", why)
	}
	work, err := os.MkdirTemp(o.Work, o.Suite+"-")
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = removeAll(work)
		}
	}()

	type entry struct {
		sys    System
		repair Repairer
	}
	var list []entry
	if o.Repair != nil {
		list = append(list, entry{System{Name: "Kestiro", Kind: KindKestiro, Version: core.Version, Model: o.Model, Budget: &o.Budget}, o.Repair})
	}
	for _, a := range o.Agents {
		list = append(list, entry{System{Name: TermsFor(a.Name).Title + ", without Kestiro", Kind: KindBaseline, Tool: a.Name, Model: o.Model, Budget: &o.Budget}, a.repair})
	}
	for n, s := range list {
		outs, patches := make([]PatchOutcome, len(tasks)), map[string]string{}
		notReported, over := 0, false
		var bad failures
		for i, t := range tasks {
			outs[i] = PatchOutcome{ID: t.ID, Lang: t.Lang}
			if s.sys.CostUSD >= o.Budget.USD || over {
				outs[i].Error = "not asked: the budget was used up"
				continue
			}
			if o.Log != nil {
				o.Log(fmt.Sprintf("%s: %s, project %d of %d (%s)", title, s.sys.Name, i+1, len(tasks), t.ID))
			}
			diff, usd, err := o.one(ctx, t, s.repair, filepath.Join(work, fmt.Sprintf("p%d-%d", n, i)), o.Budget.USD-s.sys.CostUSD)
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			if err != nil && core.CodeOf(err) == core.ExitUsage {
				return nil, err
			}
			over = over || errors.Is(err, ErrBudget)
			if usd >= 0 {
				s.sys.CostUSD += usd
			} else {
				notReported++
			}
			if err != nil {
				outs[i].Error = err.Error()
			}
			if _, _, serr := o.source(ctx, t); serr == nil && !over {
				if err := bad.count(err); err != nil {
					return nil, err
				}
			}
			if strings.TrimSpace(diff) != "" {
				outs[i].Patched, patches[t.ID] = true, diff
			} else if err == nil {
				outs[i].Error = "no change was made"
			}
		}
		if len(patches) > 0 {
			solved, err := o.score(ctx, work, fmt.Sprintf("system-%d", n+1), tasks, patches)
			if err != nil {
				keep = true
				return nil, fmt.Errorf("the patches were made, but %s could not score them: %w. They are kept in %s", title, err, work)
			}
			for i := range outs {
				outs[i].Solved = outs[i].Patched && solved[outs[i].ID]
			}
		}
		if notReported > 0 {
			s.sys.Budget = nil
			s.sys.Note = "The agent did not report what it cost, so the money budget could not be checked."
		}
		if err := r.add(s.sys, outs); err != nil {
			return nil, err
		}
	}
	if missing > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d of %d projects could not be prepared; they count as not solved for every system.", missing, len(tasks)))
	}
	r.Notes = append(r.Notes, title+" itself scored the patches with the tests of each project. A task without a patch counts as not solved. No fix memory was used.",
		"The projects were given without their history, because it holds the answer. A model may still know a public repair from its training.")
	return r.done(), nil
}

// one repairs one project and returns the patch.
func (o PatchOptions) one(ctx context.Context, t PatchTask, repair Repairer, dir string, left float64) (string, float64, error) {
	if err := o.checkout(ctx, t, dir); err != nil {
		return "", 0, err
	}
	defer func() { _ = removeAll(dir) }()
	cctx, cancel := context.WithTimeout(ctx, o.Budget.PerCase)
	defer cancel()
	usd, err := repair(cctx, t, dir, o.Model, Budget{USD: left, PerCase: o.Budget.PerCase})
	if err != nil && cctx.Err() != nil {
		err = fmt.Errorf("not finished within %s", o.Budget.PerCase)
	}
	if err != nil {
		return "", usd, err
	}
	diff, err := change(ctx, dir)
	return diff, usd, err
}

// score has the suite's own program check the patches. It returns the tasks
// that are solved.
func (o PatchOptions) score(ctx context.Context, work, name string, tasks []PatchTask, patches map[string]string) (map[string]bool, error) {
	id := make([]byte, 4)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	run := "kestiro-" + name + "-" + hex.EncodeToString(id)
	var lines bytes.Buffer
	var ids []string
	enc := json.NewEncoder(&lines)
	enc.SetEscapeHTML(false)
	for _, t := range tasks {
		p, ok := patches[t.ID]
		if !ok {
			continue
		}
		ids = append(ids, t.ID)
		row := map[string]string{"instance_id": t.ID, "model_name_or_path": name, "model_patch": p}
		if o.Suite == "patcheval" {
			row = map[string]string{"cve": t.ID, "fix_patch": p}
		}
		if err := enc.Encode(row); err != nil {
			return nil, err
		}
	}
	file, err := filepath.Abs(filepath.Join(work, name+".jsonl"))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(file, lines.Bytes(), 0o600); err != nil {
		return nil, err
	}
	data, err := filepath.Abs(o.dataFile())
	if err != nil {
		return nil, err
	}
	dir, args := work, []string{"-m", "swebench.harness.run_evaluation", "--dataset_name", data, "--predictions_path", file, "--max_workers", "2", "--run_id", run, "--instance_ids"}
	args = append(args, ids...)
	if o.Suite == "patcheval" {
		dir = filepath.Join(o.Path, "patcheval", "evaluation")
		args = []string{"run_evaluation.py", "--output", run, "--patch_file", file, "--input_file", data, "--max_workers", "2", "--log_level", "INFO"}
	}
	if o.Log != nil {
		o.Log(fmt.Sprintf("%s is checking %d patches with the tests of the projects", suiteTitle(o.Suite), len(ids)))
	}
	cmd := exec.CommandContext(ctx, o.Python, args...)
	said := &tail{}
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = dir, append(minimalEnv(), "PYTHONUTF8=1"), said, said, 10*time.Second
	for _, k := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "XDG_RUNTIME_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	rerr := cmd.Run()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	solved, found := o.solved(dir, run)
	if !found {
		why := strings.TrimSpace(string(said.b))
		if rerr != nil {
			why = strings.TrimSpace(rerr.Error() + ". " + why)
		}
		return nil, fmt.Errorf("its program wrote no result: %s", why)
	}
	return solved, nil
}

// solved reads the result that the suite wrote. Forms: SWE-bench
// logs/<folder>/<run>/<model>/<task>/report.json and results.json (its
// harness/reporting.py), PatchEval evaluation_output/<run>/summary.json, with
// a results folder between them in some versions (its evaluation/README.md
// and run_evaluation.py), both read on 25 December 2026.
func (o PatchOptions) solved(dir, run string) (map[string]bool, bool) {
	out, found := map[string]bool{}, false
	if o.Suite == "patcheval" {
		for _, p := range []string{filepath.Join("evaluation_output", run), filepath.Join("evaluation_output", "results", run)} {
			b, err := os.ReadFile(filepath.Join(dir, p, "summary.json"))
			var s struct {
				Tests *struct {
					Good json.RawMessage `json:"successful_cves"`
				} `json:"poc_evaluation"`
			}
			if err != nil || json.Unmarshal(b, &s) != nil || s.Tests == nil {
				continue
			}
			found = true
			for _, id := range cveID.FindAllString(string(s.Tests.Good), -1) {
				out[id] = true
			}
		}
		return out, found
	}
	files, _ := filepath.Glob(filepath.Join(dir, "logs", "*", run, "*", "*", "report.json"))
	for _, f := range files {
		var rep map[string]struct {
			Resolved bool `json:"resolved"`
		}
		if b, err := os.ReadFile(f); err != nil || json.Unmarshal(b, &rep) != nil {
			continue
		}
		found = true
		for id, x := range rep {
			out[id] = out[id] || x.Resolved
		}
	}
	files, _ = filepath.Glob(filepath.Join(dir, "logs", "*", run, "results.json"))
	for _, f := range files {
		var res struct {
			IDs *[]string `json:"resolved_ids"`
		}
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &res) == nil && res.IDs != nil {
			found = true
			for _, id := range *res.IDs {
				out[id] = true
			}
		}
	}
	return out, found
}

func scorePatches(raw json.RawMessage) ([]Metric, error) {
	var outs []PatchOutcome
	if err := json.Unmarshal(raw, &outs); err != nil {
		return nil, err
	}
	patched, solved := 0, 0
	for _, o := range outs {
		if o.Patched {
			patched++
		}
		if o.Solved && o.Patched {
			solved++
		}
	}
	return []Metric{
		{ID: "solved", Name: "Solved", Value: float64(solved), Of: float64(len(outs)), Better: "higher", Main: true},
		{ID: "patched", Name: "Patches made", Value: float64(patched), Of: float64(len(outs)), Better: "higher"},
	}, nil
}
