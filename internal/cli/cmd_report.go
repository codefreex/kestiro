// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/report"
)

// newReportCmd builds `kestiro report` (UI-012).
func newReportCmd(app *App) *cobra.Command {
	var ff fndFilter
	var format, out, title string
	var email bool
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Write a report in md, html, json, sarif, csv, pdf or docx",
		Long: `Write a report of this project's findings.

Formats: md (Markdown), html (one self-contained page with light and dark themes),
json, sarif (SARIF 2.1.0 for code-scanning tools), csv (for spreadsheets),
pdf and docx (written here, no browser needed).
Without --format, the ending of the file name decides (report.html gives html).
By default the report covers every finding; narrow it with the filter flags or --scan latest.`,
		Example: `  kestiro report -o report.html
  kestiro report --scan latest --format sarif -o kestiro.sarif
  kestiro report --format pdf -o report.pdf
  kestiro report --status open,fixing --severity high`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("format") {
				if f, ok := report.FormatOfFile(out); ok {
					format = string(f)
				} else if app.JSON {
					format = "json"
				}
			}
			f, err := report.ParseFormat(format)
			if err != nil {
				return core.Usage("%v", err)
			}
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, false)
			if findings.IsNotFound(err) {
				// An empty report is still a valid report, but only for a
				// folder that exists (no project is recorded for a typo).
				proj, err = fndProject(ctx, app, st, true)
			}
			if err != nil {
				return fndErr(err)
			}
			fl, desc, err := ff.build(ctx, st, proj.ID)
			if err != nil {
				return err
			}
			list, err := st.List(ctx, fl)
			if err != nil {
				return fndErr(err)
			}
			rep := &report.Report{Title: title, Project: proj, Findings: list, Filters: desc}
			if fl.ScanID != "" {
				sc, err := st.Scan(ctx, fl.ScanID)
				if err != nil {
					return fndErr(err)
				}
				rep.Scan = sc
			}
			var buf bytes.Buffer
			if err := report.Write(&buf, f, rep); err != nil {
				return err
			}
			if email {
				if err := emailReport(cmd, app, title, proj.Name, buf.String(), len(list)); err != nil {
					return err
				}
			}
			if out == "" || out == "-" {
				_, err := app.Out.Write(buf.Bytes())
				return err
			}
			if err := fndWriteFile(out, buf.Bytes()); err != nil {
				return err
			}
			return app.Print(map[string]any{"path": out, "format": string(f), "findings": len(list), "emailed": email}, func(w io.Writer) {
				fmt.Fprintf(w, "Wrote the %s report (%s) to %s.\n", fndFormatName(f), fndCount(len(list), "finding"), out)
				if email {
					fmt.Fprintln(w, "Sent the report to the email alert channel.")
				}
			})
		},
	}
	ff.bind(cmd, "all")
	cmd.Flags().StringVar(&format, "format", "", "md, html, json, sarif, csv, pdf or docx (default: what the file name says, otherwise md)")
	cmd.Flags().StringVarP(&out, "output", "o", "", "write to this file instead of standard output")
	cmd.Flags().StringVar(&title, "title", "", "report title (default: Security report: <project>)")
	cmd.Flags().BoolVar(&email, "email", false, "also send the report to the email alert channel (kestiro alerts add email)")
	return cmd
}

func emailReport(cmd *cobra.Command, app *App, title, project, body string, n int) error {
	_, chans, err := openAlerts(cmd.Context(), app)
	if err != nil {
		return err
	}
	list, err := chans.List(cmd.Context())
	if err != nil {
		return err
	}
	var mail *notify.Email
	for _, c := range list {
		if c.Kind == notify.KindEmail && c.Enabled {
			mail, err = chans.Mail(cmd.Context(), c.ID)
			if err != nil {
				return err
			}
			break
		}
	}
	if mail == nil {
		return core.Usage("no email alert channel is on; add one with kestiro alerts add email")
	}
	if title == "" {
		title = "Security report: " + project
	}
	fields := splitReportFields(body)
	_, err = mail.Send(cmd.Context(), notify.Event{
		Type:    notify.EventJobResult,
		Title:   title,
		Summary: fmt.Sprintf("%s. The report is in this message.", fndCount(n, "finding")),
		Fields:  fields,
	})
	return err
}

func splitReportFields(body string) []notify.Field {
	const chunk = 1800
	var fields []notify.Field
	for i, part := 0, 1; i < len(body) && part <= 8; part++ {
		end := i + chunk
		if end > len(body) {
			end = len(body)
		}
		label := "Report"
		if part > 1 {
			label = fmt.Sprintf("Report (%d)", part)
		}
		fields = append(fields, notify.Field{Label: label, Value: body[i:end]})
		i = end
		if i < len(body) && part == 8 {
			fields = append(fields, notify.Field{Label: "Report", Value: "The rest of the report is in the downloaded file."})
		}
	}
	return fields
}

func fndFormatName(f report.Format) string {
	switch f {
	case report.Markdown:
		return "Markdown"
	case report.SARIF:
		return "SARIF"
	}
	return strings.ToUpper(string(f))
}
