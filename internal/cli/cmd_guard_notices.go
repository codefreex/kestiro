// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/watch"
)

func init() {
	RegisterGuardSubcommand(newGuardNoticesCmd)
	RegisterGuardSubcommand(newGuardMemoryCmd)
}

// grdNeedPerson refuses to answer for a program: an agent that runs commands
// must not judge what Guard says about it.
func grdNeedPerson() error {
	if !grdInteractive() {
		return core.Refused("answering needs an interactive terminal; agents cannot answer what Guard noticed about them")
	}
	return nil
}

func grdNumber(s string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimPrefix(s, "#"), 10, 64)
	if err != nil || n <= 0 {
		return 0, core.Usage("%q is not a number from the list", s)
	}
	return n, nil
}

func grdWatchErr(err error, id int64) error {
	switch {
	case errors.Is(err, watch.ErrNotFound):
		return core.Usage("there is no number %d; run the command without it to see the list", id)
	case errors.Is(err, watch.ErrAnswered):
		return core.Refused("number %d is answered already", id)
	}
	return err
}

var grdOutcomeText = map[string]string{watch.OutcomeTold: "Noticed", watch.OutcomeHeld: "Held", watch.OutcomeBlocked: "Blocked", watch.OutcomeApproved: "Approved"}

func newGuardNoticesCmd(app *App) *cobra.Command {
	var all bool
	var agent string
	var limit int
	cmd := &cobra.Command{
		Use:   "notices",
		Short: "List and answer what Guard noticed about your agents",
		Long: `Guard notices unusual behaviour, two agents changing the same thing, ids the agent was not shown, orders
saved in an agent's memory, and browser steps outside your rules, when your policy asks for it.

Answer "normal" when the agent should do this: Guard then remembers it for this agent. Answer "problem" when
it should not. Answering needs an interactive terminal, so an agent cannot answer for itself.`,
		Example: `  kestiro guard notices
  kestiro guard notices answer 12 normal`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			list, err := watch.New(db).Notices(cmd.Context(), watch.NoticeFilter{Agent: agent, Open: !all, Limit: limit})
			if err != nil {
				return err
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "Nothing to answer.")
					return
				}
				for _, n := range list {
					grdPrintNotice(w, n)
				}
				fmt.Fprintln(w, "\nAnswer with: kestiro guard notices answer <number> normal|problem")
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&all, "all", false, "include answered ones")
	f.StringVar(&agent, "agent", "", "only this agent")
	f.IntVar(&limit, "limit", 50, "most notices to list")
	cmd.AddCommand(&cobra.Command{
		Use:   "answer <number> normal|problem",
		Short: "Say whether something Guard noticed is normal or a problem",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[1] != watch.AnswerNormal && args[1] != watch.AnswerProblem {
				return core.Usage("answer normal or problem")
			}
			id, err := grdNumber(args[0])
			if err != nil {
				return err
			}
			if err := grdNeedPerson(); err != nil {
				return err
			}
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			n, err := watch.New(db).Close(cmd.Context(), id, grdActor(), args[1])
			if err != nil {
				return grdWatchErr(err, id)
			}
			return app.Print(n, func(w io.Writer) { grdPrintNotice(w, n) })
		},
	})
	return cmd
}

func grdPrintNotice(w io.Writer, n watch.Noted) {
	fmt.Fprintf(w, "%d  %s  %s  %s  %s\n", n.ID, grdOutcomeText[n.Outcome], grdTime(n.LastAt), orDash(approvals.Readable(n.Agent)), approvals.Readable(n.Tool))
	fmt.Fprintf(w, "    %s\n", approvals.Readable(n.Reason))
	if n.Times > 1 {
		fmt.Fprintf(w, "    Seen %d times since %s\n", n.Times, grdTime(n.At))
	}
	if n.ClosedAt != nil {
		fmt.Fprintf(w, "    Answered %s by %s\n", n.Answer, n.ClosedBy)
	}
}

var grdMemoryText = map[string]string{watch.MemoryQuarantined: "Held", watch.MemoryKept: "Saved", watch.MemoryReleased: "Kept", watch.MemoryRemoved: "Removed"}

func newGuardMemoryCmd(app *App) *cobra.Command {
	var all bool
	var agent string
	var limit int
	cmd := &cobra.Command{
		Use:   "memory",
		Short: "List, keep and remove entries in your agents' memory",
		Long: `When your policy checks agents' memory, Guard holds back texts that would give an agent orders later. They wait
here until a person decides. Texts that were saved although Guard noticed them are listed too.

A kept text may be saved and read again. A removed text is taken out whenever an agent reads its memory
through the proxy or the gateway, and cannot be saved again. Deciding needs an interactive terminal.`,
		Example: `  kestiro guard memory
  kestiro guard memory remove 3`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			state := watch.MemoryToReview
			if all {
				state = ""
			}
			list, err := watch.New(db).Memory(cmd.Context(), state, agent, limit)
			if err != nil {
				return err
			}
			if !grdInteractive() {
				// An agent that runs this command must not read the orders
				// that were kept from it.
				for i := range list {
					list[i].Text = ""
				}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No memory entry waits for you.")
					return
				}
				for _, m := range list {
					grdPrintMemory(w, m)
				}
				fmt.Fprintln(w, "\nDecide with: kestiro guard memory keep <number>, or kestiro guard memory remove <number>")
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&all, "all", false, "include every recorded entry")
	f.StringVar(&agent, "agent", "", "only this agent")
	f.IntVar(&limit, "limit", 50, "most entries to list")
	cmd.AddCommand(grdMemoryDecideCmd(app, "keep", "Let an entry be saved and read again", watch.MemoryReleased),
		grdMemoryDecideCmd(app, "remove", "Take an entry out of everything an agent reads", watch.MemoryRemoved))
	return cmd
}

func grdMemoryDecideCmd(app *App, use, short, state string) *cobra.Command {
	return &cobra.Command{
		Use: use + " <number>", Short: short, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := grdNumber(args[0])
			if err != nil {
				return err
			}
			if err := grdNeedPerson(); err != nil {
				return err
			}
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			m, err := watch.New(db).DecideMemory(cmd.Context(), id, state, grdActor())
			if err != nil {
				return grdWatchErr(err, id)
			}
			return app.Print(m, func(w io.Writer) {
				grdPrintMemory(w, m)
				if state == watch.MemoryReleased {
					fmt.Fprintln(w, "The agent can save it again. Kestiro does not save it for the agent.")
				}
			})
		},
	}
}

func grdPrintMemory(w io.Writer, m watch.MemoryEntry) {
	fmt.Fprintf(w, "%d  %s  %s  %s  in %s\n", m.ID, grdMemoryText[m.State], grdTime(m.At), orDash(approvals.Readable(m.Agent)), approvals.Readable(m.Place))
	if m.Why != "" {
		fmt.Fprintf(w, "    Why:  %s\n", approvals.Readable(m.Why))
	}
	if m.Source != "" {
		fmt.Fprintf(w, "    After reading: %s\n", approvals.Readable(m.Source))
	}
	if m.Text != "" {
		fmt.Fprintf(w, "    Text: %s\n", strings.ReplaceAll(approvals.Readable(m.Text), "\n", "\n          "))
	} else {
		fmt.Fprintln(w, "    Text: shown only in an interactive terminal")
	}
	if m.DecidedBy != "" {
		fmt.Fprintf(w, "    Decided by %s\n", m.DecidedBy)
	}
}
