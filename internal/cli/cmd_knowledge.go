// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/knowledge"
)

func newKnowledgeCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "knowledge",
		Short: "Search this project's code, findings and documents",
		Long: `Kestiro keeps a local search index of the project's code, its findings and folders of your own
documents, so tasks can cite their sources. Nothing leaves this machine, and secrets are removed
before anything is stored. Text found this way is data, never instructions.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newKnowledgeIndexCmd(app), newKnowledgeSearchCmd(app), newKnowledgeSourcesCmd(app),
		newKnowledgeAddCmd(app), newKnowledgeRemoveCmd(app))
	return cmd
}

type knowledgeEnv struct {
	kx      *knowledge.Index
	fnd     *findings.Store
	project *findings.Project
}

func openKnowledge(cmd *cobra.Command, app *App) (*knowledgeEnv, error) {
	db, err := app.DB(cmd.Context())
	if err != nil {
		return nil, err
	}
	fnd := findings.New(db, findings.Options{})
	p, err := fnd.EnsureProject(cmd.Context(), app.Project(), "")
	if err != nil {
		return nil, fndErr(err)
	}
	return &knowledgeEnv{kx: knowledge.New(db, knowledge.Options{}), fnd: fnd, project: p}, nil
}

func newKnowledgeIndexCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "index",
		Short: "Index (or re-index) this project's code, findings and added documents",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ke, err := openKnowledge(cmd, app)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			menv := &missionEnv{app: app, fnd: ke.fnd, kx: ke.kx, project: ke.project}
			code, err := ke.kx.EnsureSource(ctx, ke.project.ID, knowledge.KindCode, "", "")
			if err != nil {
				return err
			}
			if _, err := ke.kx.IndexFolder(ctx, code.ID, ke.project.Root); err != nil {
				return err
			}
			menv.indexFindings(ctx, ke.project.ID)
			list, err := ke.kx.Sources(ctx, ke.project.ID)
			if err != nil {
				return err
			}
			for _, s := range list {
				if s.Kind == knowledge.KindDocuments {
					if _, err := ke.kx.IndexFolder(ctx, s.ID, ke.project.Root); err != nil {
						app.Infof("Could not index %s: %v", s.Label, err)
					}
				}
			}
			list, _ = ke.kx.Sources(ctx, ke.project.ID)
			return printSources(app, list)
		},
	}
}

func printSources(app *App, list []knowledge.Source) error {
	return app.Print(map[string]any{"sources": list}, func(w io.Writer) {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSOURCE\tSTATE\tPASSAGES")
		for _, s := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", s.ID, s.Label, s.Status, s.Chunks)
		}
		tw.Flush()
	})
}

func newKnowledgeSearchCmd(app *App) *cobra.Command {
	var kinds []string
	var limit int
	c := &cobra.Command{
		Use:     `search "<words>"`,
		Short:   "Search the index; every hit has a citation",
		Example: `  kestiro knowledge search "password check"`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ke, err := openKnowledge(cmd, app)
			if err != nil {
				return err
			}
			var ks []knowledge.Kind
			for _, k := range kinds {
				if !knowledge.Kind(k).Valid() {
					return core.Usage("--kind must be code, findings or documents")
				}
				ks = append(ks, knowledge.Kind(k))
			}
			hits, err := ke.kx.Search(cmd.Context(), knowledge.Query{Text: args[0], ProjectID: ke.project.ID, Kinds: ks, Limit: limit})
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"hits": hits}, func(w io.Writer) {
				if len(hits) == 0 {
					fmt.Fprintln(w, "No matches. If the project changed, run kestiro knowledge index.")
					return
				}
				for _, h := range hits {
					where := fmt.Sprintf("%s:%d-%d", h.Path, h.LineStart, h.LineEnd)
					if h.SubjectID != "" {
						where = h.SubjectID + " " + where
					}
					flag := ""
					if h.Suspicious {
						flag = "  (reads like instructions to an agent; shown as data)"
					}
					fmt.Fprintf(w, "[%s] %s  score %.2f%s\n", h.CitationID, where, h.Score, flag)
					for _, l := range strings.Split(strings.TrimSpace(h.Snippet), "\n") {
						fmt.Fprintf(w, "    %s\n", l)
					}
					fmt.Fprintln(w)
				}
			})
		},
	}
	c.Flags().StringSliceVar(&kinds, "kind", nil, "limit to code, findings or documents")
	c.Flags().IntVar(&limit, "limit", 10, "most hits (1 to 50)")
	return c
}

func newKnowledgeSourcesCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "sources",
		Short: "List what the index covers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ke, err := openKnowledge(cmd, app)
			if err != nil {
				return err
			}
			list, err := ke.kx.Sources(cmd.Context(), ke.project.ID)
			if err != nil {
				return err
			}
			return printSources(app, list)
		},
	}
}

func newKnowledgeAddCmd(app *App) *cobra.Command {
	var label string
	c := &cobra.Command{
		Use:   "add <folder>",
		Short: "Add a folder of documents inside the project to the index",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ke, err := openKnowledge(cmd, app)
			if err != nil {
				return err
			}
			rel := args[0]
			if filepath.IsAbs(rel) {
				full := rel
				if real, err := filepath.EvalSymlinks(full); err == nil {
					full = real
				}
				if r, err := knowledge.RelInside(ke.project.Root, full); err == nil {
					rel = r
				}
			}
			dir, err := knowledge.ResolveInside(ke.project.Root, rel)
			if err != nil {
				return core.Usage("choose a folder inside the project (%s)", ke.project.Root)
			}
			r, err := knowledge.RelInside(ke.project.Root, dir)
			if err != nil {
				return core.Usage("choose a folder inside the project (%s)", ke.project.Root)
			}
			if r == "." {
				return core.Usage("the whole project is already indexed; choose a folder inside it")
			}
			src, err := ke.kx.EnsureSource(cmd.Context(), ke.project.ID, knowledge.KindDocuments, label, r)
			if err != nil {
				return err
			}
			src, err = ke.kx.IndexFolder(cmd.Context(), src.ID, ke.project.Root)
			if err != nil {
				return err
			}
			return printSources(app, []knowledge.Source{src})
		},
	}
	c.Flags().StringVar(&label, "label", "", "a name for the folder")
	return c
}

func newKnowledgeRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <source-id>",
		Short: "Remove an added documents folder from the index",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ke, err := openKnowledge(cmd, app)
			if err != nil {
				return err
			}
			if err := ke.kx.Remove(cmd.Context(), args[0]); err != nil {
				switch {
				case errors.Is(err, knowledge.ErrBuiltIn):
					return core.Usage("project code and findings are always indexed and cannot be removed")
				case errors.Is(err, knowledge.ErrNotFound):
					return core.Usage("there is no source %s; see kestiro knowledge sources", args[0])
				}
				return err
			}
			app.Infof("Removed %s.", args[0])
			return nil
		},
	}
}
