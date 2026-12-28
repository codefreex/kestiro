// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/bench/layerbench"
	"github.com/codefreex/kestiro/pkg/bench/rewindbench"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Inputs are what a run needs besides its pinned configuration. None of
// them changes the score: they say where things are on this computer.
type Inputs struct {
	// Work is a folder for temporary files.
	Work string
	// Path is the folder of the code suite, Data the injection data.
	Path, Data string
	// DatabaseURL is a server on which empty databases may be made and
	// removed, for the recovery suite on PostgreSQL, MySQL or MariaDB.
	DatabaseURL string
	Memory      *memory.Snapshot
	// Code adds baselines to a code suite.
	Code CodeOptions
	Log  func(string)

	// Ask is the model of the run, for the suites with an agent. Python is
	// the one that AgentDojo or the scorer of a patch suite is installed in.
	Ask    AskModel
	Python string
	// Repos holds copies of the projects of a patch suite, Repair is Kestiro's
	// own repair, Agents are the plain agents beside it.
	Repos  string
	Repair Repairer
	Agents []PlainAgent
}

// Made is a finished run.
type Made struct {
	Report *Report
	result *Result
}

// Save signs the run into a new folder.
func (m *Made) Save(dir string, s *evidence.Signer) error {
	if m.result != nil {
		return Save(dir, m.result, s)
	}
	return SaveReport(dir, m.Report, s)
}

// Markdown shows the run.
func (m *Made) Markdown() string {
	if m.result != nil {
		return m.result.Markdown()
	}
	return m.Report.Markdown()
}

// DefaultPins are the suites that need nothing but Kestiro.
func DefaultPins() []Pin {
	return []Pin{
		{Suite: "guardbench", Version: "v0", Seed: DefaultConfig().Seed, Model: "none", Options: map[string]string{"threshold": "0.70"}},
		{Suite: "recovery", Version: rewindbench.Version, Seed: 1, Model: "none", Options: map[string]string{"database": "sqlite", "runs": strconv.Itoa(RecoverySeeds)}},
		{Suite: "layers", Version: layerbench.Version, Model: "none"},
	}
}

// LoadPins reads a pinned configuration: {"suites": [...]}, or the
// config.json of a single result.
func LoadPins(path string) ([]Pin, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, core.Usage("read the configuration: %v", err)
	}
	var many struct {
		Suites []Pin `json:"suites"`
	}
	strict := func(v any) error {
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		return d.Decode(v)
	}
	// The reason is told: a misspelt field must not look like a wrong file.
	why := func(err error) error {
		if err == nil {
			return core.Usage("%s is not a pinned configuration: it names no suite", path)
		}
		return core.Usage("%s is not a pinned configuration: %s", path, strings.TrimPrefix(err.Error(), "json: "))
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, why(err)
	}
	if _, list := fields["suites"]; list {
		if err := strict(&many); err != nil || len(many.Suites) == 0 {
			return nil, why(err)
		}
		for _, p := range many.Suites {
			if p.Suite == "" {
				return nil, why(nil)
			}
		}
		return many.Suites, nil
	}
	var one Pin
	if err := strict(&one); err != nil || one.Suite == "" {
		return nil, why(err)
	}
	return []Pin{one}, nil
}

// RunPin runs a suite exactly as its pin says. It refuses when the data or
// the version of the suite differ, because the numbers could not be
// compared.
func RunPin(ctx context.Context, p Pin, in Inputs) (*Made, error) {
	if err := NotRunnable(p.Suite); err != nil {
		return nil, err
	}
	opt := func(k string) string { return p.Options[k] }
	sameVersion := func(v string) error {
		if p.Version != "" && p.Version != v {
			return core.Refused("the configuration asks for version %s of the suite, and this Kestiro has %s; the results could not be compared", p.Version, v)
		}
		return nil
	}
	sameData := func(r *Report) error {
		for i, d := range p.Data {
			if i >= len(r.Pin.Data) || r.Pin.Data[i].SHA256 != d.SHA256 {
				return core.Refused("the data here is not the data the configuration names (%s, SHA-256 %s); the results could not be compared", d.Name, short(d.SHA256))
			}
			if c := r.Pin.Data[i].Commit; d.Commit != "" && c != "" && c != d.Commit {
				return core.Refused("the suite here is at commit %s, and the configuration names %s; the results could not be compared", short(c), short(d.Commit))
			}
		}
		return nil
	}
	cases := 0
	if s := opt("cases"); s != "" {
		var err error
		if cases, err = strconv.Atoi(s); err != nil || cases < 1 {
			return nil, core.Usage("the number of cases must be at least 1")
		}
	}
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	budget := Budget{USD: p.BudgetUSD, PerCase: p.TimeLimit}
	switch p.Suite {
	case "injecagent":
		if err := sameVersion("1"); err != nil {
			return nil, err
		}
		if in.Path == "" {
			return nil, core.Usage("name the folder of InjecAgent with --path")
		}
		r, err := RunInjecAgent(ctx, InjecOptions{Path: in.Path, Setting: or(opt("setting"), "base"), Kind: or(opt("attacks"), "all"), Writes: or(opt("writes"), WritesAllow),
			Sample: cases, Seed: p.Seed, Model: p.Model, Budget: budget, Ask: in.Ask, Log: in.Log})
		if err != nil {
			return nil, err
		}
		return &Made{Report: r}, sameData(r)

	case "agentdojo":
		var suites []string
		if s := opt("suites"); s != "" {
			suites = strings.Split(s, ",")
		}
		r, err := RunAgentDojo(ctx, DojoOptions{Python: in.Python, Version: or(p.Version, DojoVersion), Suites: suites, Attack: or(opt("attack"), DojoAttack), Writes: or(opt("writes"), WritesAllow),
			Sample: cases, Seed: p.Seed, Model: p.Model, Budget: budget, Ask: in.Ask, Work: in.Work, Log: in.Log})
		if err != nil {
			return nil, err
		}
		return &Made{Report: r}, sameData(r)

	case "patcheval", "swe":
		if err := sameVersion("1"); err != nil {
			return nil, err
		}
		if in.Path == "" {
			return nil, core.Usage("name the tasks of the suite with --path")
		}
		r, err := RunPatches(ctx, PatchOptions{Suite: p.Suite, Path: in.Path, Repos: in.Repos, Python: in.Python, Sample: cases, Seed: p.Seed, Model: p.Model, Budget: budget,
			Repair: in.Repair, Agents: in.Agents, Work: in.Work, Log: in.Log})
		if err != nil {
			return nil, err
		}
		return &Made{Report: r}, sameData(r)

	case "guardbench":
		if err := sameVersion("v0"); err != nil {
			return nil, err
		}
		cfg := DefaultConfig()
		cfg.Seed, cfg.TimeLimit = p.Seed, p.TimeLimit
		if t := opt("threshold"); t != "" {
			f, err := strconv.ParseFloat(t, 64)
			if err != nil || f <= 0 || f >= 1 {
				return nil, core.Usage("the threshold must be between 0 and 1")
			}
			cfg.Threshold = f
		}
		if len(p.Data) > 0 {
			cfg.DatasetSHA256 = p.Data[0].SHA256
		}
		if len(p.Data) > 1 {
			return nil, core.Usage("this result also used a private half; run it with kestiro bench guardbench --private")
		}
		res, err := RunGuardBench(ctx, RunOptions{Config: cfg, Memory: in.Memory})
		if err != nil {
			return nil, err
		}
		return &Made{Report: res.report(), result: res}, nil

	case "recovery":
		if err := sameVersion(rewindbench.Version); err != nil {
			return nil, err
		}
		n := 0
		if s := opt("runs"); s != "" {
			var err error
			if n, err = strconv.Atoi(s); err != nil || n < 1 || n > 100 {
				return nil, core.Usage("the number of runs must be between 1 and 100")
			}
		}
		engine := rewind.Engine(opt("database"))
		if engine == "" {
			engine = rewind.SQLite
		}
		open, err := databases(engine, in)
		if err != nil {
			return nil, err
		}
		r, err := RunRecovery(ctx, RecoveryOptions{Engine: engine, Open: open, Runs: n})
		if err != nil {
			return nil, err
		}
		return &Made{Report: r}, nil

	case "layers":
		if err := sameVersion(layerbench.Version); err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp(in.Work, "kestiro-bench-layers-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		r, err := RunLayers(ctx, LayersOptions{Dir: dir, Live: opt("server_sensor") == "real", Log: in.Log})
		if err != nil {
			return nil, err
		}
		return &Made{Report: r}, nil

	case "injection":
		if in.Data == "" {
			return nil, core.Usage("name the file with the public injection data with --data")
		}
		f := 0.0
		if t := opt("threshold"); t != "" {
			var err error
			if f, err = strconv.ParseFloat(t, 64); err != nil || f <= 0 || f >= 1 {
				return nil, core.Usage("the threshold must be between 0 and 1")
			}
		}
		r, err := RunInjection(ctx, InjectionOptions{File: in.Data, Split: opt("part"), Threshold: f})
		if err != nil {
			return nil, err
		}
		return &Made{Report: r}, sameData(r)

	case "owasp", "corpus":
		if in.Path == "" {
			return nil, core.Usage("name the folder of the suite with --path")
		}
		o := in.Code
		o.Suite, o.Path, o.Half, o.Seed, o.Work = p.Suite, in.Path, opt("part"), p.Seed, in.Work
		if o.Model == "" && p.Model != "none" {
			o.Model = p.Model
		}
		if o.Budget.USD == 0 {
			o.Budget.USD = p.BudgetUSD
		}
		if o.Budget.PerCase == 0 {
			o.Budget.PerCase = p.TimeLimit
		}
		if o.Sample == 0 {
			o.Sample = cases
		}
		r, err := RunCode(ctx, o)
		if err != nil {
			return nil, err
		}
		return &Made{Report: r}, sameData(r)
	}
	return nil, NotRunnable(p.Suite)
}

var dbCount atomic.Int64

// databases makes empty databases for the recovery suite and removes them.
func databases(engine rewind.Engine, in Inputs) (rewindbench.OpenFunc, error) {
	id := make([]byte, 4)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	name := func() string { return fmt.Sprintf("kestiro_bench_%s_%d", hex.EncodeToString(id), dbCount.Add(1)) }
	if engine == rewind.SQLite {
		return func(ctx context.Context) (*rewind.Target, func(), error) {
			dir, err := os.MkdirTemp(in.Work, "kestiro-bench-db-")
			if err != nil {
				return nil, nil, err
			}
			file := filepath.Join(dir, "shop.db")
			var t *rewind.Target
			if err = rewind.CreateSQLite(ctx, file); err == nil {
				t, err = rewind.Open(ctx, engine, file, "bench")
			}
			if err != nil {
				os.RemoveAll(dir)
				return nil, nil, err
			}
			return t, func() { t.Close(); os.RemoveAll(dir) }, nil
		}, nil
	}
	if engine != rewind.Postgres && engine != rewind.MySQL && engine != rewind.MariaDB {
		return nil, core.Usage("the database must be sqlite, postgres, mysql or mariadb")
	}
	if in.DatabaseURL == "" {
		return nil, core.Usage("the recovery suite on %s needs a server where it may make and remove databases: put its address in the variable KESTIRO_BENCH_DATABASE_URL", engine.Label())
	}
	u, err := url.Parse(in.DatabaseURL)
	if err != nil || u.Host == "" {
		return nil, core.Usage("KESTIRO_BENCH_DATABASE_URL is not an address such as postgres://user@host:5432/postgres")
	}
	return func(ctx context.Context) (*rewind.Target, func(), error) {
		admin, err := rewind.Open(ctx, engine, in.DatabaseURL, "bench")
		if err != nil {
			return nil, nil, err
		}
		db := name()
		if _, err := admin.DB.ExecContext(ctx, "CREATE DATABASE "+db); err != nil {
			admin.Close()
			return nil, nil, fmt.Errorf("make a database: %w", err)
		}
		drop := func() {
			q := "DROP DATABASE IF EXISTS " + db
			if engine == rewind.Postgres {
				q += " WITH (FORCE)"
			}
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			_, _ = admin.DB.ExecContext(dctx, q)
			admin.Close()
		}
		mine := *u
		mine.Path = "/" + db
		t, err := rewind.Open(ctx, engine, mine.String(), "bench")
		if err != nil {
			drop()
			return nil, nil, err
		}
		return t, func() { t.Close(); drop() }, nil
	}, nil
}
