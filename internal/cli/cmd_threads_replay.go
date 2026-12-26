// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/missions"
)

func newThreadsReplayCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "replay <thread-id>",
		Short: "Run a thread again from its recording and compare its actions",
		Long: `Runs a thread again with the AI answers, decisions and results that were recorded. No model is asked, no tool
runs and nothing changes. The same actions must come out; any difference is listed and ends with exit code 1.
The recording is checked first: one that was changed later is not replayed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rec, err := grdRecorder(cmd.Context(), app)
			if err != nil {
				return err
			}
			rep, err := missions.Replay(cmd.Context(), rec, args[0])
			switch {
			case errors.Is(err, recorder.ErrNotFound):
				return core.Usage("there is no recording of a thread %s; see kestiro threads list", args[0])
			case errors.Is(err, missions.ErrNoRecording):
				return core.Usage("%v", err)
			case err != nil:
				return err
			}
			if err := app.Print(rep, func(w io.Writer) { printReplay(w, rep) }); err != nil {
				return err
			}
			if !rep.Same {
				return &core.ExitError{Code: core.ExitFindings, Err: errors.New("the replay differs from the recording")}
			}
			return nil
		},
	}
}

func printReplay(w io.Writer, rep *missions.ReplayReport) {
	fmt.Fprintf(w, "Replayed thread %s from %s. No model was asked and no tool ran.\n", rep.ThreadID, grdCount(rep.Answers, "recorded AI answer"))
	line := func(c *missions.ReplayCall) string {
		if c == nil {
			return "nothing"
		}
		b, _ := json.Marshal(c.Args)
		args := string(b)
		if len(args) > 80 {
			args = args[:80] + "..."
		}
		return fmt.Sprintf("%s %s (%s)", c.Tool, args, c.Decision)
	}
	if rep.Same {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for i := range rep.Calls {
			fmt.Fprintf(tw, "%d\t%s\n", i+1, line(&rep.Calls[i]))
		}
		tw.Flush()
		fmt.Fprintf(w, "The same: all %s came out as recorded.\n", grdCount(rep.Recorded, "action"))
		return
	}
	for _, d := range rep.Differences {
		fmt.Fprintf(w, "%d  recorded  %s\n   replayed  %s\n", d.No, line(d.Recorded), line(d.Replayed))
	}
	if len(rep.Differences) == 0 {
		fmt.Fprintln(w, "The replay ended before every recorded AI answer was used.")
	}
}
