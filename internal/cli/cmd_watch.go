// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan"
)

// watchEvent is one scan run by watch, for --json (one JSON object per line).
type watchEvent struct {
	At       time.Time `json:"at"`
	Trigger  string    `json:"trigger"` // start, change, commit, interval
	Files    int       `json:"files"`
	ScanID   string    `json:"scan_id,omitempty"`
	New      []string  `json:"new"`
	Reopened int       `json:"reopened"`
	Total    int       `json:"total"`
	Error    string    `json:"error,omitempty"`
}

// newWatchCmd builds `kestiro watch` (DET-024, MON-010): re-scan changed
// files when they change or when a new commit lands, and run a full scan on
// an interval.
func newWatchCmd(app *App) *cobra.Command {
	var poll, interval time.Duration
	var onCommit, review, skipInitial bool
	var only string
	var maxRuns int
	cmd := &cobra.Command{
		Use:   "watch [path]",
		Short: "Scan continuously on commit or schedule",
		Long: `Keep scanning a project while you work. When files change, only those files (and the files they
import) are scanned again, which usually takes a second or two. With --on-commit, each new commit's files
are scanned. With --interval, a full scan also runs on that schedule. New findings are printed as they
appear and stored like any scan.

The model review is off in watch mode so it never spends money in the background; add --review to turn it
on (each run is still limited by your budget). Stop with Ctrl+C.`,
		Example: `  kestiro watch
  kestiro watch --on-commit
  kestiro watch --interval 1h --only code,secrets,deps`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			root := app.Project()
			if len(args) == 1 {
				root = args[0]
			}
			abs, err := filepath.Abs(root)
			if err != nil {
				return core.Usage("cannot use the folder %s: %v", root, err)
			}
			if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
				return core.Usage("the folder %s does not exist", root)
			}
			kinds, err := scan.ParseKinds(only)
			if err != nil {
				return core.Usage("--only: %v", err)
			}
			if poll < 200*time.Millisecond {
				return core.Usage("--poll must be at least 200ms")
			}
			if interval != 0 && interval < time.Minute {
				return core.Usage("--interval must be at least 1m")
			}
			w := &watcher{app: app, cmd: cmd, root: abs, kinds: kinds, review: review, poll: poll, interval: interval, onCommit: onCommit, maxRuns: maxRuns}
			return w.loop(ctx, skipInitial)
		},
	}
	fl := cmd.Flags()
	fl.DurationVar(&poll, "poll", 2*time.Second, "how often to look for changed files")
	fl.DurationVar(&interval, "interval", 0, "also run a full scan this often (for example 1h); off by default")
	fl.BoolVar(&onCommit, "on-commit", false, "scan the files of each new commit instead of every saved change")
	fl.BoolVar(&review, "review", false, "allow the model review on each run (spends from your budget)")
	fl.BoolVar(&skipInitial, "skip-initial", false, "do not run a full scan when starting")
	fl.StringVar(&only, "only", "", "comma-separated checks to run (default: all)")
	fl.IntVar(&maxRuns, "max-runs", 0, "stop after this many scans (0 = until stopped)")
	_ = fl.MarkHidden("max-runs")
	return cmd
}

type fileStamp struct {
	size int64
	mod  time.Time
}

type watcher struct {
	app      *App
	cmd      *cobra.Command
	root     string
	kinds    []scan.Kind
	review   bool
	poll     time.Duration
	interval time.Duration
	onCommit bool
	maxRuns  int
	runs     int
}

func (w *watcher) snapshot(ctx context.Context) (map[string]fileStamp, error) {
	files, err := scan.ListFiles(ctx, os.DirFS(w.root))
	if err != nil {
		return nil, err
	}
	snap := make(map[string]fileStamp, len(files))
	for _, f := range files {
		fi, err := os.Stat(filepath.Join(w.root, filepath.FromSlash(f.Rel)))
		if err != nil {
			continue
		}
		snap[f.Rel] = fileStamp{fi.Size(), fi.ModTime()}
	}
	return snap, nil
}

func changedSince(old, cur map[string]fileStamp) []string {
	var out []string
	for p, s := range cur {
		if o, ok := old[p]; !ok || o != s {
			out = append(out, p)
		}
	}
	return out
}

func (w *watcher) loop(ctx context.Context, skipInitial bool) error {
	snap, err := w.snapshot(ctx)
	if err != nil {
		return err
	}
	head := gitHead(ctx, w.root)
	if w.onCommit && head == "" {
		return core.Usage("--on-commit needs a git repository with at least one commit")
	}
	w.app.Infof("Watching %s. Press Ctrl+C to stop.", w.root)
	lastFull := time.Now()
	if !skipInitial {
		if w.run(ctx, "start", nil) {
			return nil
		}
	}
	tick := time.NewTicker(w.poll)
	defer tick.Stop()
	var pending []string
	for {
		select {
		case <-ctx.Done():
			w.app.Infof("Stopped watching.")
			return nil
		case <-tick.C:
		}
		if w.interval > 0 && time.Since(lastFull) >= w.interval {
			lastFull = time.Now()
			if w.run(ctx, "interval", nil) {
				return nil
			}
			if snap, err = w.snapshot(ctx); err != nil {
				return err
			}
			continue
		}
		if w.onCommit {
			cur := gitHead(ctx, w.root)
			if cur == "" || cur == head {
				continue
			}
			files, err := scan.ChangedFiles(ctx, w.root, head)
			head = cur
			if err != nil {
				w.app.Infof("Could not list the new commit's files: %v", err)
				continue
			}
			if len(files) > 0 && w.run(ctx, "commit", files) {
				return nil
			}
			continue
		}
		cur, err := w.snapshot(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}
		changed := changedSince(snap, cur)
		snap = cur
		if len(changed) > 0 {
			// Wait one more poll so editors finish writing.
			pending = append(pending, changed...)
			continue
		}
		if len(pending) > 0 {
			files := uniqueStrings(pending)
			pending = nil
			if w.run(ctx, "change", files) {
				return nil
			}
		}
	}
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// run scans once and reports new findings. It returns true when watch
// should stop (max runs reached or interrupted).
func (w *watcher) run(ctx context.Context, trigger string, files []string) bool {
	run := scanRun{Root: w.root, Kinds: w.kinds, Review: w.review}
	ev := watchEvent{At: time.Now().UTC(), Trigger: trigger}
	if files != nil {
		all, err := scan.ListFiles(ctx, os.DirFS(w.root))
		if err == nil {
			run.Files = scan.WithRelated(os.DirFS(w.root), all, files)
		} else {
			run.Files = files
		}
		ev.Files = len(run.Files)
	}
	out, err := runScan(ctx, w.cmd, w.app, run)
	w.runs++
	if err != nil {
		if ctx.Err() != nil {
			return true
		}
		ev.Error = err.Error()
		w.emit(ev, nil)
		return w.maxRuns > 0 && w.runs >= w.maxRuns
	}
	if out.Result != nil && files == nil {
		ev.Files = out.Result.Files
	}
	var fresh []findings.Finding
	if out.Ingest != nil {
		ev.Reopened = out.Ingest.Reopened
		// New findings are the ones first seen in this scan.
		for _, f := range out.Findings {
			if out.Scan != nil && f.FirstSeenScan == out.Scan.ID {
				fresh = append(fresh, f)
				ev.New = append(ev.New, f.ID)
			}
		}
	}
	if out.Scan != nil {
		ev.ScanID = out.Scan.ID
	}
	ev.Total = len(out.Findings)
	w.emit(ev, fresh)
	return w.maxRuns > 0 && w.runs >= w.maxRuns
}

func (w *watcher) emit(ev watchEvent, fresh []findings.Finding) {
	if w.app.JSON {
		if ev.New == nil {
			ev.New = []string{}
		}
		// One JSON object per line, so the output can be read as a stream.
		_ = json.NewEncoder(w.app.Out).Encode(ev)
		return
	}
	out := w.app.Out
	stamp := ev.At.Local().Format("15:04:05")
	if ev.Error != "" {
		fmt.Fprintf(out, "%s  Scan failed: %s\n", stamp, ev.Error)
		return
	}
	what := map[string]string{"start": "Full scan", "interval": "Scheduled full scan", "change": "Changed files", "commit": "New commit"}[ev.Trigger]
	fmt.Fprintf(out, "%s  %s: %s scanned, %s new", stamp, what, fndCount(ev.Files, "file"), fndCount(len(fresh), "finding"))
	if ev.Reopened > 0 {
		fmt.Fprintf(out, ", %d came back", ev.Reopened)
	}
	fmt.Fprintln(out, ".")
	printFindingLines(out, fresh)
}

func printFindingLines(out io.Writer, fs []findings.Finding) {
	for _, f := range fs {
		fmt.Fprintf(out, "  %-8s %-11s %-11s %s (%s)\n", f.ID, findings.SeverityText(f.Severity), findings.LabelShort(f.Label), fndTrunc(f.Title, 70), fndWhere(&f))
	}
}
