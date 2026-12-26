// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package report

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// A findings report as PDF, written in pure Go with the standard Helvetica
// fonts. No browser is needed.

const (
	pdfPageW   = 612.0
	pdfPageH   = 792.0
	pdfLeft    = 54.0
	pdfRight   = 558.0
	pdfTop     = 738.0
	pdfBottom  = 54.0
	pdfBody    = 10.0
	pdfLeading = 13.0
	pdfWidth   = pdfRight - pdfLeft
)

type pdfLine struct {
	text string
	bold bool
	size float64
}

func writePDF(w io.Writer, r *Report) error {
	lines := pdfLines(r)
	pages := pdfPaginate(lines)
	if len(pages) == 0 {
		pages = [][]pdfLine{{{text: r.title(), bold: true, size: 16}}}
	}
	return pdfWrite(w, pages, Footer(r.version()))
}

func pdfLines(r *Report) []pdfLine {
	sum := Summarize(r.Findings)
	var out []pdfLine
	add := func(text string, bold bool, size float64) {
		if size == 0 {
			size = pdfBody
		}
		for _, part := range pdfWrap(text, size, bold) {
			out = append(out, pdfLine{text: part, bold: bold, size: size})
		}
	}
	blank := func() { out = append(out, pdfLine{size: pdfBody}) }

	add(r.title(), true, 16)
	if r.SampleData {
		add("Sample data. These findings are examples, not results from your code.", true, 10)
	}
	meta := []string{stamp(r.generated())}
	if r.Project != nil && r.Project.Name != "" {
		meta = append(meta, "Project "+r.Project.Name)
	}
	if r.Filters != "" {
		meta = append(meta, "Showing "+r.Filters)
	}
	add(strings.Join(meta, "  |  "), false, 9)
	if sl := scanLine(r.Scan); sl != "" {
		add(sl, false, 9)
	}
	blank()
	add("Summary", true, 12)
	add(fmt.Sprintf("Still open: %d (%d critical or high)", sum.Active, sum.ActiveCritHigh), false, 10)
	add(fmt.Sprintf("Confirmed (proof attached): %d", sum.Confirmed), false, 10)
	add(fmt.Sprintf("Fixed: %d    Risk accepted: %d    Not reproduced: %d",
		sum.ByStatus["fixed"], sum.ByStatus["accepted"], sum.ByStatus["not_reproduced"]), false, 10)
	blank()
	add("Findings", true, 12)
	if len(r.Findings) == 0 {
		add("No findings match this report.", false, 10)
		return out
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		blank()
		add(fmt.Sprintf("%s  %s", f.ID, f.Title), true, 11)
		add(fmt.Sprintf("%s  |  %s  |  %s", pdfSeverity(f), findings.LabelText(f.Label), findings.StatusText(f.Status)), false, 9)
		if where := location(f); where != "" {
			add("Where: "+where, false, 9)
		}
		if f.Description != "" {
			add(f.Description, false, 10)
		}
		if f.Remediation != "" {
			add("Fix: "+f.Remediation, false, 10)
		}
		if line := acceptanceLine(f.Acceptance); line != "" {
			add(line, false, 9)
		}
	}
	return out
}

func pdfSeverity(f *findings.Finding) string {
	switch f.Severity {
	case core.SevCritical:
		return "Critical"
	case core.SevHigh:
		return "High"
	case core.SevMedium:
		return "Medium"
	case core.SevLow:
		return "Low"
	case core.SevInfo:
		return "Info"
	}
	return string(f.Severity)
}

func pdfPaginate(lines []pdfLine) [][]pdfLine {
	var pages [][]pdfLine
	var page []pdfLine
	y := pdfTop
	for _, ln := range lines {
		need := pdfLeading
		if ln.size > pdfBody {
			need = ln.size + 4
		}
		if y-need < pdfBottom+16 && len(page) > 0 {
			pages = append(pages, page)
			page = nil
			y = pdfTop
		}
		page = append(page, ln)
		y -= need
	}
	if len(page) > 0 {
		pages = append(pages, page)
	}
	return pages
}

func pdfWrite(w io.Writer, pages [][]pdfLine, footer string) error {
	nPages := len(pages)
	// Objects: 1 catalog, 2 pages, then for each page a page object and a
	// content stream, then two fonts.
	pageObj := func(i int) int { return 3 + i*2 }
	contentObj := func(i int) int { return 4 + i*2 }
	font1 := 3 + nPages*2
	font2 := font1 + 1
	nObj := font2

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, nObj+1)
	writeObj := func(id int, body string) {
		offsets[id] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, body)
	}

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	var kids strings.Builder
	for i := 0; i < nPages; i++ {
		if i > 0 {
			kids.WriteByte(' ')
		}
		fmt.Fprintf(&kids, "%d 0 R", pageObj(i))
	}
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), nPages))

	for i, page := range pages {
		var content bytes.Buffer
		y := pdfTop
		for _, ln := range page {
			size := ln.size
			if size == 0 {
				size = pdfBody
			}
			font := "/F1"
			if ln.bold {
				font = "/F2"
			}
			fmt.Fprintf(&content, "BT %s %.1f Tf %.1f %.1f Td (%s) Tj ET\n", font, size, pdfLeft, y, pdfEscape(ln.text))
			need := pdfLeading
			if size > pdfBody {
				need = size + 4
			}
			y -= need
		}
		fmt.Fprintf(&content, "BT /F1 8 Tf %.1f 32 Td (%s) Tj ET\n", pdfLeft, pdfEscape(footer))
		fmt.Fprintf(&content, "BT /F1 8 Tf 500 32 Td (%s) Tj ET\n", pdfEscape(fmt.Sprintf("%d / %d", i+1, nPages)))
		stream := content.String()
		writeObj(pageObj(i), fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Contents %d 0 R /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> >>",
			pdfPageW, pdfPageH, contentObj(i), font1, font2))
		writeObj(contentObj(i), fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(stream), stream))
	}
	writeObj(font1, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	writeObj(font2, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", nObj+1)
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= nObj; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", nObj+1, xref)
	_, err := w.Write(buf.Bytes())
	return err
}

func pdfWrap(s string, size float64, bold bool) []string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return []string{""}
	}
	max := pdfWidth
	var lines []string
	var cur strings.Builder
	width := 0.0
	flush := func() {
		lines = append(lines, cur.String())
		cur.Reset()
		width = 0
	}
	for _, word := range strings.Split(s, " ") {
		ww := pdfTextWidth(word, size, bold)
		space := 0.0
		if cur.Len() > 0 {
			space = pdfTextWidth(" ", size, bold)
		}
		if cur.Len() > 0 && width+space+ww > max {
			flush()
		}
		if ww > max {
			for _, r := range word {
				rw := pdfRuneWidth(r, size, bold)
				if cur.Len() > 0 && width+rw > max {
					flush()
				}
				cur.WriteRune(r)
				width += rw
			}
			continue
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
			width += space
		}
		cur.WriteString(word)
		width += ww
	}
	if cur.Len() > 0 || len(lines) == 0 {
		flush()
	}
	return lines
}

func pdfTextWidth(s string, size float64, bold bool) float64 {
	w := 0.0
	for _, r := range s {
		w += pdfRuneWidth(r, size, bold)
	}
	return w
}

func pdfRuneWidth(r rune, size float64, bold bool) float64 {
	// Helvetica average widths as a fraction of the font size. Bold is a
	// little wider. This is enough to wrap lines without overflowing.
	f := 0.50
	switch {
	case r == ' ':
		f = 0.28
	case r >= 'A' && r <= 'Z':
		f = 0.67
	case r >= '0' && r <= '9':
		f = 0.56
	case unicode.IsPunct(r):
		f = 0.33
	}
	if bold {
		f *= 1.06
	}
	return f * size
}

func pdfEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		c := pdfWinAnsi(r)
		switch c {
		case '(', ')', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\n', '\r', '\t':
			b.WriteByte(' ')
		default:
			if c < 32 || c == 127 {
				b.WriteByte('?')
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

func pdfWinAnsi(r rune) byte {
	switch r {
	case '·', '•':
		return 0xB7
	case '–', '—':
		return '-'
	case '‘', '’':
		return '\''
	case '“', '”':
		return '"'
	case '▲', '▼', '■':
		return '*'
	}
	if r < 128 {
		return byte(r)
	}
	if r <= 255 {
		return byte(r)
	}
	return '?'
}
