// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package report

import (
	"archive/zip"
	"fmt"
	"io"
	"strings"

	"github.com/codefreex/kestiro/pkg/findings"
)

// A findings report as a Word document (.docx), written in pure Go.

func writeDOCX(w io.Writer, r *Report) error {
	zw := zip.NewWriter(w)
	files := []struct{ name, body string }{
		{"[Content_Types].xml", docxContentTypes},
		{"_rels/.rels", docxRels},
		{"word/_rels/document.xml.rels", docxDocRels},
		{"word/document.xml", docxDocument(r)},
	}
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
		h.SetModTime(r.generated())
		fw, err := zw.CreateHeader(h)
		if err != nil {
			_ = zw.Close()
			return err
		}
		if _, err := io.WriteString(fw, f.body); err != nil {
			_ = zw.Close()
			return err
		}
	}
	return zw.Close()
}

const docxContentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`

const docxRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`

const docxDocRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
</Relationships>`

func docxDocument(r *Report) string {
	sum := Summarize(r.Findings)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)
	docxP(&b, r.title(), true, 32)
	if r.SampleData {
		docxP(&b, "Sample data. These findings are examples, not results from your code.", true, 20)
	}
	meta := stamp(r.generated())
	if r.Project != nil && r.Project.Name != "" {
		meta += "  |  Project " + r.Project.Name
	}
	if r.Filters != "" {
		meta += "  |  Showing " + r.Filters
	}
	docxP(&b, meta, false, 18)
	if sl := scanLine(r.Scan); sl != "" {
		docxP(&b, sl, false, 18)
	}
	docxP(&b, "Summary", true, 24)
	docxP(&b, fmt.Sprintf("Still open: %d (%d critical or high)", sum.Active, sum.ActiveCritHigh), false, 20)
	docxP(&b, fmt.Sprintf("Confirmed (proof attached): %d", sum.Confirmed), false, 20)
	docxP(&b, fmt.Sprintf("Fixed: %d    Risk accepted: %d    Not reproduced: %d",
		sum.ByStatus["fixed"], sum.ByStatus["accepted"], sum.ByStatus["not_reproduced"]), false, 20)
	docxP(&b, "Findings", true, 24)
	if len(r.Findings) == 0 {
		docxP(&b, "No findings match this report.", false, 20)
	} else {
		for i := range r.Findings {
			f := &r.Findings[i]
			docxP(&b, f.ID+"  "+f.Title, true, 22)
			docxP(&b, pdfSeverity(f)+"  |  "+findings.LabelText(f.Label)+"  |  "+findings.StatusText(f.Status), false, 18)
			if where := location(f); where != "" {
				docxP(&b, "Where: "+where, false, 18)
			}
			if f.Description != "" {
				docxP(&b, f.Description, false, 20)
			}
			if f.Remediation != "" {
				docxP(&b, "Fix: "+f.Remediation, false, 20)
			}
			if line := acceptanceLine(f.Acceptance); line != "" {
				docxP(&b, line, false, 18)
			}
		}
	}
	docxP(&b, Footer(r.version()), false, 16)
	b.WriteString(`</w:body></w:document>`)
	return b.String()
}

func docxP(b *strings.Builder, text string, bold bool, halfPoints int) {
	b.WriteString(`<w:p><w:r>`)
	if bold || halfPoints != 20 {
		b.WriteString(`<w:rPr>`)
		if bold {
			b.WriteString(`<w:b/>`)
		}
		fmt.Fprintf(b, `<w:sz w:val="%d"/>`, halfPoints)
		b.WriteString(`</w:rPr>`)
	}
	b.WriteString(`<w:t xml:space="preserve">`)
	b.WriteString(docxEscape(text))
	b.WriteString(`</w:t></w:r></w:p>`)
}

func docxEscape(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}
