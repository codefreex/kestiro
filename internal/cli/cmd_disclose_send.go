// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
)

// The only commands that let something leave this computer. Each handles one
// item, shows it first, needs the person at an interactive terminal who
// types a word, and then their passphrase. --yes has no effect on any step
// (DSK-005, GAP-047).

// dskAnswer reads one typed line from the terminal. Tests replace it.
var dskAnswer = func(app *App, prompt string) (string, error) {
	fmt.Fprint(app.Err, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return "", core.Refused("nothing was typed")
	}
	return strings.TrimSpace(line), nil
}

// dskType asks the person to type word.
func dskType(prompt, word string, app *App) error {
	got, err := dskAnswer(app, prompt)
	if err != nil {
		return err
	}
	if got != word {
		return core.Refused("not confirmed, so nothing was done")
	}
	return nil
}

// dskClick runs one confirmed step: the first call says what has to be
// confirmed, the person confirms it with their passphrase, the second call
// does it.
func dskClick(cmd *cobra.Command, app *App, f func(desk.Click) error) error {
	c := desk.Click{By: grdActor()}
	err := f(c)
	var need *approvals.NeedsDevice
	if !errors.As(err, &need) {
		return err
	}
	svc, err := grdApprovals(cmd.Context(), app)
	if err != nil {
		return err
	}
	fmt.Fprintf(app.Err, "%s\n%s\n", need.Request.What, need.Request.Target)
	if _, err := approveHere(cmd, app, svc, need.Request, "confirmed at the terminal"); err != nil {
		if errors.Is(err, approvals.ErrStepUp) {
			return core.Refused("%v", err)
		}
		return err
	}
	c.ApprovalID = need.Request.ID
	return f(c)
}

func newDiscloseSendCmds(app *App) []*cobra.Command {
	send := &cobra.Command{Use: "send <report>", Short: "Read one report and send it", Args: cobra.ExactArgs(1),
		Long: `Shows the exact report, asks you to type SEND after reading it and then for your passphrase, and sends it to the
programme, the maintainers or the vendor. For a platform without an interface it writes the finished text
to a file and gives you the page where you submit it.

This works for one report at a time, only at an interactive terminal, and --yes does not skip anything.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "send a report", func(cmd *cobra.Command, s *desk.Service, a []string) error {
				r, err := dskReport(cmd.Context(), s, a[0])
				if err != nil {
					return err
				}
				s.Opened(cmd.Context(), r.ID, grdActor())
				v, err := s.View(cmd.Context(), r.ID)
				if err != nil {
					return err
				}
				dskPrintView(app.Err, v)
				if v.Report.State == desk.ReportReview || v.Report.State == desk.ReportReady {
					if !v.Ready {
						return core.Refused("it cannot be sent yet; see the lines marked NOT YET")
					}
					if err := dskType("Type SEND if you have read it and it is right: ", "SEND", app); err != nil {
						return err
					}
					if _, err := s.MarkReviewed(cmd.Context(), r.ID, v.Digest, grdActor()); err != nil {
						return err
					}
				}
				if err := dskClick(cmd, app, func(c desk.Click) error {
					r, err = s.ReleaseReport(cmd.Context(), v.Report.ID, c)
					return err
				}); err != nil {
					return err
				}
				say := "Sent."
				if r.State == desk.ReportHanded {
					say = "The report is ready in " + r.Sent.File + "."
					if v.Outgoing.SubmitURL != "" {
						say += " Submit it at " + v.Outgoing.SubmitURL + "."
					}
					say += " Then write down the number: kestiro disclose submitted " + r.ID + " --reference <number>"
				}
				return dskPrintReport(app, r, say)
			})(cmd, args)
		}}

	var viaGitHub bool
	cve := &cobra.Command{Use: "cve <report>", Short: "Ask for a CVE number for one accepted flaw", Args: cobra.ExactArgs(1),
		Long: `Writes the CVE record and the answers for the request form to files, or with --github asks GitHub through the
advisory (this needs the maintainers' right in the repository).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "request a CVE number", func(cmd *cobra.Command, s *desk.Service, a []string) error {
				r, err := dskReport(cmd.Context(), s, a[0])
				if err != nil {
					return err
				}
				id := r.ID
				if err := dskClick(cmd, app, func(c desk.Click) error {
					r, err = s.ReleaseCVE(cmd.Context(), id, viaGitHub, c)
					return err
				}); err != nil {
					return err
				}
				say := "Asked GitHub for a CVE number."
				if r.CVE.File != "" {
					say = "The request is ready in " + r.CVE.File + ". Submit it yourself, then write down the number with: kestiro disclose outcome " + id + " accepted --cve <number>"
				}
				return dskPrintReport(app, r, say)
			})(cmd, args)
		}}
	cve.Flags().BoolVar(&viaGitHub, "github", false, "ask through the GitHub advisory")

	offer := &cobra.Command{Use: "offer-fix <report>", Short: "Put the tested fix into the private fork of the advisory", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "offer a fix", func(cmd *cobra.Command, s *desk.Service, a []string) error {
			r, err := dskReport(cmd.Context(), s, a[0])
			if err != nil {
				return err
			}
			id := r.ID
			if err := dskClick(cmd, app, func(c desk.Click) error {
				r, err = s.ReleaseFix(cmd.Context(), id, c)
				return err
			}); err != nil {
				return err
			}
			return dskPrintReport(app, r, "The fix is offered at "+r.Offered.URL)
		})(cmd, args)
	}}

	var preview string
	publish := &cobra.Command{Use: "publish <report>", Short: "Make the public page of one flaw, after the fix or the disclosure date", Args: cobra.ExactArgs(1),
		Long: `Writes the page, the list of findings, the CVE table, a badge and a short text for your own channels as files.
Nothing is uploaded. It is refused before the fix is out or the disclosure date has passed, and where the
programme does not allow publishing.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "publish a page", func(cmd *cobra.Command, s *desk.Service, a []string) error {
				r, err := dskReport(cmd.Context(), s, a[0])
				if err != nil {
					return err
				}
				id := r.ID
				if preview != "" {
					b, err := s.Preview(cmd.Context(), id)
					if err != nil {
						return err
					}
					if err := os.WriteFile(preview, b, 0o600); err != nil {
						return fmt.Errorf("write the preview: %w", err)
					}
					return dskPrintReport(app, r, "The preview is in "+preview+". Nothing was published.")
				}
				if err := dskClick(cmd, app, func(c desk.Click) error {
					r, err = s.ReleasePage(cmd.Context(), id, c)
					return err
				}); err != nil {
					return err
				}
				return dskPrintReport(app, r, "The page is in "+filepath.Join(s.PublicDir(), "research", r.Publication.Slug+".html")+". Upload the folder "+s.PublicDir()+" to your website yourself.")
			})(cmd, args)
		}}
	publish.Flags().StringVar(&preview, "preview", "", "only write the page to this file and look at it")
	unpublish := &cobra.Command{Use: "unpublish <report>", Short: "Take a page out of the prepared files", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "remove a page", func(cmd *cobra.Command, s *desk.Service, a []string) error {
			r, err := dskReport(cmd.Context(), s, a[0])
			if err != nil {
				return err
			}
			if r, err = s.Unpublish(cmd.Context(), r.ID, grdActor()); err != nil {
				return err
			}
			return dskPrintReport(app, r, "Removed here. If you uploaded it, remove it there too.")
		})(cmd, args)
	}}
	pages := &cobra.Command{Use: "pages", Short: "List the public pages and where the files are", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		return dskRun(app, func(cmd *cobra.Command, s *desk.Service, _ []string) error {
			l, err := s.Published()
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"folder": s.PublicDir(), "ledger": l}, func(w io.Writer) {
				fmt.Fprintf(w, "%s, %s, %s sent. Files: %s\n", dskCount(len(l.Pages), "page", "pages"), dskCount(l.CVEs, "CVE number", "CVE numbers"), dskCount(l.Fixes, "fix", "fixes"), s.PublicDir())
				for _, p := range l.Pages {
					fmt.Fprintf(w, "  %s  %s  %s\n", p.PublishedAt.Format("2006-01-02"), p.CVE, p.Title)
				}
			})
		})(cmd, args)
	}}
	return []*cobra.Command{send, cve, offer, publish, unpublish, pages}
}
