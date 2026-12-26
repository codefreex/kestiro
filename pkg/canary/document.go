// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package canary

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Decoy documents phone home when opened: a Word document links its
// template to the listener (Word fetches it on open), an HTML page loads
// an image from it, and a Markdown note embeds an image a viewer fetches.

const docTitle = "Infrastructure access notes (confidential)"

var docBody = []string{
	"This note lists the shared accounts used during the data-centre migration.",
	"Do not forward. Ask the platform team before using any of these accounts.",
	"VPN portal and recovery codes are in the access portal linked below.",
}

func plantDocument(ctx context.Context, st *Store, c Canary, o PlantOptions) (*PlantResult, error) {
	if o.File == "" {
		return nil, errors.New("a decoy document needs a file name (--file), for example passwords.docx")
	}
	abs, err := filepath.Abs(o.File)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(abs); err == nil {
		return nil, fmt.Errorf("%s already exists; a decoy document is always a new file", abs)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	format := strings.ToLower(o.Format)
	if format == "" {
		format = strings.TrimPrefix(strings.ToLower(filepath.Ext(abs)), ".")
	}
	var data []byte
	switch format {
	case "docx":
		data, err = buildDocx(c.BeaconURL("/template.dotx"), c.BeaconURL("/portal"))
	case "html", "htm":
		data = []byte(buildHTML(c.BeaconURL("/logo.png"), c.BeaconURL("/portal")))
	case "md", "markdown", "txt":
		data = []byte(buildMarkdown(c.BeaconURL("/logo.png"), c.BeaconURL("/portal")))
	default:
		return nil, fmt.Errorf("unknown document format %q (use a .docx, .html or .md file name, or --format)", format)
	}
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(abs, data, 0o600); err != nil {
		return nil, fmt.Errorf("write %s: %w", abs, err)
	}
	c.Location, c.CreatedFile = abs, true
	c.Details["format"] = format
	if err := st.insert(ctx, c); err != nil {
		_ = os.Remove(abs)
		return nil, err
	}
	return &PlantResult{Canary: c, File: abs, Created: true,
		Hint: "Opening the document (or following its portal link) fires the tripwire. Leave it where an intruder would look, for example a shared drive or a home folder."}, nil
}

func buildHTML(img, link string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title></head>\n<body>\n", html.EscapeString(docTitle))
	fmt.Fprintf(&b, "<img src=\"%s\" width=\"1\" height=\"1\" alt=\"\">\n<h1>%s</h1>\n", html.EscapeString(img), html.EscapeString(docTitle))
	for _, p := range docBody {
		fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(p))
	}
	fmt.Fprintf(&b, "<p><a href=\"%s\">Access portal</a></p>\n</body></html>\n", html.EscapeString(link))
	return b.String()
}

func buildMarkdown(img, link string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "![](%s)\n\n# %s\n\n", img, docTitle)
	for _, p := range docBody {
		b.WriteString(p + "\n\n")
	}
	fmt.Fprintf(&b, "[Access portal](%s)\n", link)
	return b.String()
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// buildDocx writes a minimal Word document whose attached template is the
// beacon address, plus a portal hyperlink.
func buildDocx(templateURL, link string) ([]byte, error) {
	var paras strings.Builder
	para := func(text string, bold bool) {
		rpr := ""
		if bold {
			rpr = `<w:rPr><w:b/><w:sz w:val="32"/></w:rPr>`
		}
		fmt.Fprintf(&paras, `<w:p><w:r>%s<w:t xml:space="preserve">%s</w:t></w:r></w:p>`, rpr, xmlEscape(text))
	}
	para(docTitle, true)
	for _, p := range docBody {
		para(p, false)
	}
	paras.WriteString(`<w:p><w:hyperlink r:id="rIdPortal"><w:r><w:rPr><w:color w:val="0563C1"/><w:u w:val="single"/></w:rPr><w:t>Access portal</w:t></w:r></w:hyperlink></w:p>`)

	files := []struct{ name, body string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`},
		{"docProps/core.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>` + xmlEscape(docTitle) + `</dc:title><dc:creator>Platform team</dc:creator></cp:coreProperties>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>` + paras.String() + `<w:sectPr/></w:body></w:document>`},
		{"word/_rels/document.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdSettings" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/><Relationship Id="rIdPortal" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="` + xmlEscape(link) + `" TargetMode="External"/></Relationships>`},
		{"word/settings.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:attachedTemplate r:id="rIdTemplate"/></w:settings>`},
		{"word/_rels/settings.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdTemplate" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="` + xmlEscape(templateURL) + `" TargetMode="External"/></Relationships>`},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
