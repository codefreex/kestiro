// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
)

// newAlertsRulesCmd is `kestiro alerts rules`: what every channel follows.
func newAlertsRulesCmd(app *App) *cobra.Command {
	var quiet, zone, console, due string
	var noQuiet, holdUrgent bool
	var group, reminder time.Duration
	var perMinute int
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Show or change quiet hours, grouping, reminders and due dates",
		Long: `Without flags, shows the rules every channel follows.

In quiet hours only urgent alerts are sent: an action that waits for an answer, Stop agents, an
attack, an incident and the like. The rest arrives together when quiet hours end. Alerts that are
not urgent wait a moment for others, so a burst becomes one message.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, _, err := openAlerts(cmd.Context(), app)
			if err != nil {
				return err
			}
			center := alertTeller(app, db).Hub.Center()
			set, err := center.Settings(cmd.Context())
			if err != nil {
				return err
			}
			ch := cmd.Flags().Changed
			change := false
			for _, n := range []string{"quiet", "no-quiet", "timezone", "hold-urgent", "group", "max-per-minute", "reminder", "console-url", "due"} {
				change = change || ch(n)
			}
			if change {
				if err := needPerson("changing when alerts are sent"); err != nil {
					return err
				}
				if ch("quiet") {
					from, to, ok := strings.Cut(quiet, "-")
					if !ok {
						return core.Usage("write quiet hours as 22:00-07:00")
					}
					set.Quiet.Enabled, set.Quiet.From, set.Quiet.To = true, strings.TrimSpace(from), strings.TrimSpace(to)
				}
				if noQuiet {
					set.Quiet.Enabled = false
				}
				if ch("timezone") {
					set.Quiet.Zone = zone
				}
				if ch("hold-urgent") {
					set.Quiet.HoldUrgent = holdUrgent
				}
				if ch("group") {
					set.GroupSeconds = int(group / time.Second)
				}
				if ch("max-per-minute") {
					set.MaxPerMinute = perMinute
				}
				if ch("reminder") {
					set.ReminderMinutes = int(reminder / time.Minute)
				}
				if ch("console-url") {
					set.ConsoleURL = strings.TrimSpace(console)
				}
				if ch("due") {
					if err := alertDue(due, &set.Due); err != nil {
						return err
					}
				}
				if err := set.Validate(); err != nil {
					return core.Usage("%s", err.Error())
				}
				if err := center.SaveSettings(cmd.Context(), set, fndActor()); err != nil {
					return err
				}
			}
			return app.Print(set, func(w io.Writer) { printAlertRules(w, set) })
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&quiet, "quiet", "", "quiet hours, for example 22:00-07:00")
	fl.BoolVar(&noQuiet, "no-quiet", false, "turn quiet hours off")
	fl.StringVar(&zone, "timezone", "", "time zone of the quiet hours, for example Europe/Berlin (default: this computer's)")
	fl.BoolVar(&holdUrgent, "hold-urgent", false, "hold urgent alerts back in quiet hours too; a held action is then denied without anyone having been told")
	fl.DurationVar(&group, "group", time.Minute, "how long alerts that are not urgent wait for others (0 sends each at once)")
	fl.IntVar(&perMinute, "max-per-minute", 6, "separate messages a channel gets in a minute; the rest arrives as one")
	fl.DurationVar(&reminder, "reminder", 5*time.Minute, "remind this long before the time of a held action runs out (0: no reminder)")
	fl.StringVar(&console, "console-url", "", "address people open from an alert, when it is not this computer's own console")
	fl.StringVar(&due, "due", "", "days to fix a finding, for example critical=7,high=30,medium=90,low=0")
	return cmd
}

func alertDue(s string, d *notify.DueDays) error {
	into := map[string]*int{"critical": &d.Critical, "high": &d.High, "medium": &d.Medium, "low": &d.Low}
	for _, p := range strings.Split(s, ",") {
		sev, days, _ := strings.Cut(strings.TrimSpace(p), "=")
		n, err := strconv.Atoi(strings.TrimSpace(days))
		at := into[strings.ToLower(strings.TrimSpace(sev))]
		if err != nil || at == nil {
			return core.Usage("write --due as critical=7,high=30,medium=90,low=0 (days; 0 sets no due date)")
		}
		*at = n
	}
	return nil
}

func printAlertRules(w io.Writer, set notify.Settings) {
	q := "off"
	if set.Quiet.Enabled {
		zone := set.Quiet.Zone
		if zone == "" {
			zone = "this computer's time zone"
		}
		q = fmt.Sprintf("%s to %s (%s)", set.Quiet.From, set.Quiet.To, zone)
		if set.Quiet.HoldUrgent {
			q += ", urgent alerts wait too"
		} else {
			q += ", urgent alerts are sent"
		}
	}
	rem := "none"
	if set.ReminderMinutes > 0 {
		rem = fmt.Sprintf("%d minutes before the time runs out", set.ReminderMinutes)
	}
	fmt.Fprintf(w, "Quiet hours: %s\n", q)
	fmt.Fprintf(w, "Grouping: alerts that are not urgent wait %d seconds for others; at most %d messages a minute for each channel\n", set.GroupSeconds, set.MaxPerMinute)
	fmt.Fprintf(w, "Reminder for a held action: %s\n", rem)
	fmt.Fprintf(w, "Time to fix a finding: critical %s, high %s, medium %s, low %s (an alert at 80%%)\n",
		alertDays(set.Due.Critical), alertDays(set.Due.High), alertDays(set.Due.Medium), alertDays(set.Due.Low))
	if set.ConsoleURL != "" {
		fmt.Fprintf(w, "Links open: %s\n", set.ConsoleURL)
	}
}

func alertDays(n int) string {
	switch n {
	case 0:
		return "no limit"
	case 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}
