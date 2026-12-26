// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// rcvPrintSchema lists the tables a recovery brings back as a whole.
func rcvPrintSchema(w io.Writer, p *rewind.Plan) {
	if len(p.Schema) == 0 {
		return
	}
	fmt.Fprintln(w, "\n  Tables:")
	for _, s := range p.Schema {
		what := s.Kind.Label()
		if s.RowsBack > 0 {
			what += fmt.Sprintf(" (%s)", grdCount(int(s.RowsBack), "row"))
		}
		fmt.Fprintf(w, "    %s: %s\n", s.Ref, what)
		if s.Note != "" {
			fmt.Fprintf(w, "      %s\n", s.Note)
		}
		for _, a := range s.Actions {
			fmt.Fprintf(w, "      - %s\n", a)
		}
		for _, k := range s.Kept {
			fmt.Fprintf(w, "      Stays as it is now: %s\n", k)
		}
		if s.Blocking {
			fmt.Fprintf(w, "      Choose with --choose %s=original or --choose %s=skip.\n", s.Ref, s.Ref)
		}
	}
}

// rcvPrintBulk lists the tables where so many rows change that they are
// handled together.
func rcvPrintBulk(w io.Writer, p *rewind.Plan, rows bool) {
	if len(p.Bulk) == 0 {
		return
	}
	fmt.Fprintln(w, "\n  Rows handled together, because there are so many:")
	for _, b := range p.Bulk {
		fmt.Fprintf(w, "    %s of %s: %s\n", grdCount(b.Rows, "row"), rewind.TableName(b.Table), strings.ToLower(b.Kind.Label()))
		if b.Note != "" {
			fmt.Fprintf(w, "      %s\n", b.Note)
		}
		if len(b.Fields) > 0 {
			var fields []string
			for f, n := range b.Fields {
				fields = append(fields, fmt.Sprintf("%s (%d)", f, n))
			}
			sort.Strings(fields)
			fmt.Fprintf(w, "      Fields: %s\n", strings.Join(fields, ", "))
		}
		for i, st := range b.Sample {
			if i == 3 && !rows {
				break
			}
			fmt.Fprintf(w, "      for example %s\n", st.Ref)
		}
	}
}

// rcvWhat describes a recovery to the person who approves it.
func rcvWhat(rows, tables int, sessions []string) string {
	what := "Recover " + grdCount(rows, "row")
	if tables > 0 {
		what = "Bring back " + grdCount(tables, "table")
		if rows > 0 {
			what += " and recover " + grdCount(rows, "row")
		}
	}
	return what + " changed by " + strings.Join(sessions, ", ")
}

func rcvPrintNotes(w io.Writer, rec *rewind.Recovery) {
	for _, n := range rec.Notes {
		fmt.Fprintf(w, "  Note: %s\n", n)
	}
}
