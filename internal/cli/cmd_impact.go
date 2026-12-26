// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// impactOutput is what kestiro impact prints.
type impactOutput struct {
	Project string           `json:"project"`
	Numbers *findings.Impact `json:"numbers"`
	Changed int              `json:"findings_changed"`
}

// newImpactCmd builds `kestiro impact`.
func newImpactCmd(app *App) *cobra.Command {
	var in findings.Impact
	var clear bool
	cmd := &cobra.Command{
		Use:   "impact",
		Short: "Enter what a loss would cost, to see money at risk on findings",
		Long: `With your own numbers Kestiro shows on each finding what the flaw could cost, and how it was worked out.
Kestiro never fills in or guesses a number: without yours, no amount is shown. The numbers stay on this
computer.

A flaw that can expose data counts the records, one that can stop the service counts the outage, and one
that can change payments counts one day of payments. A loss of at least --serious-loss raises the
priority of the finding.`,
		Example: `  kestiro impact --currency EUR --records 20000 --cost-per-record 12.50
  kestiro impact --outage-hours 8 --outage-cost-per-hour 1500 --serious-loss 100000
  kestiro impact
  kestiro impact --clear`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			p, err := fndProject(ctx, app, st, true)
			if err != nil {
				return fndErr(err)
			}
			now, err := st.Impact(ctx, p.ID)
			if err != nil {
				return err
			}
			out := impactOutput{Project: p.Name, Numbers: now}
			set := map[string]func(*findings.Impact){
				"currency":             func(i *findings.Impact) { i.Currency = in.Currency },
				"records":              func(i *findings.Impact) { i.Records = in.Records },
				"cost-per-record":      func(i *findings.Impact) { i.CostPerRecord = in.CostPerRecord },
				"outage-hours":         func(i *findings.Impact) { i.OutageHours = in.OutageHours },
				"outage-cost-per-hour": func(i *findings.Impact) { i.OutageCostPerHour = in.OutageCostPerHour },
				"payments-per-day":     func(i *findings.Impact) { i.PaymentsPerDay = in.PaymentsPerDay },
				"serious-loss":         func(i *findings.Impact) { i.SeriousLoss = in.SeriousLoss },
			}
			changed := false
			next := findings.Impact{}
			if now != nil {
				next = *now
			}
			for name, f := range set {
				if cmd.Flags().Changed(name) {
					f(&next)
					changed = true
				}
			}
			switch {
			case clear && changed:
				return core.Usage("use --clear on its own")
			case clear:
				if out.Changed, err = st.SetImpact(ctx, p.ID, nil, fndActor()); err != nil {
					return fndErr(err)
				}
				out.Numbers = nil
			case changed:
				if out.Changed, err = st.SetImpact(ctx, p.ID, &next, fndActor()); err != nil {
					return fndErr(err)
				}
				out.Numbers = &next
			}
			return app.Print(out, func(w io.Writer) {
				i := out.Numbers
				if i == nil {
					fmt.Fprintf(w, "No numbers are entered for %s, so findings show no amount.\nEnter some, for example: kestiro impact --currency EUR --records 20000 --cost-per-record 12.50\n", p.Name)
					return
				}
				row := func(name string, v float64, money bool) {
					if v == 0 {
						return
					}
					c := ""
					if money {
						c = i.Currency
					}
					fmt.Fprintf(w, "  %-26s %s\n", name, findings.Price(v, c))
				}
				fmt.Fprintf(w, "Your numbers for %s:\n", p.Name)
				row("Records about people", i.Records, false)
				row("Cost of one leaked record", i.CostPerRecord, true)
				row("Hours an outage could last", i.OutageHours, false)
				row("Cost of an hour's outage", i.OutageCostPerHour, true)
				row("Payments in a day", i.PaymentsPerDay, true)
				row("A loss is serious from", i.SeriousLoss, true)
				if changed {
					fmt.Fprintf(w, "The amounts on %s were brought up to date.\n", fndCount(out.Changed, "finding"))
				}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&in.Currency, "currency", "", "three-letter currency code, such as EUR")
	f.Float64Var(&in.Records, "records", 0, "how many people's records the project keeps")
	f.Float64Var(&in.CostPerRecord, "cost-per-record", 0, "what one leaked record would cost")
	f.Float64Var(&in.OutageHours, "outage-hours", 0, "how many hours an outage could last")
	f.Float64Var(&in.OutageCostPerHour, "outage-cost-per-hour", 0, "what an hour without the service costs")
	f.Float64Var(&in.PaymentsPerDay, "payments-per-day", 0, "money that goes through the project in a day")
	f.Float64Var(&in.SeriousLoss, "serious-loss", 0, "the amount from which a loss is serious")
	f.BoolVar(&clear, "clear", false, "remove the numbers")
	return cmd
}
