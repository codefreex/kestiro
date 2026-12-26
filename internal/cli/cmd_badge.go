// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"html"
	"io"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

const (
	badgeLabel   = "secured by"
	badgeMessage = "Kestiro"
	badgeColor   = "1A22E0" // Kestiro Blue on the light README surface
	badgeLink    = "https://kestiro.io"
)

// badgeShieldsURL is a static badge: it carries no project data, so viewing
// a README never tells anyone anything about the project's findings.
func badgeShieldsURL() string {
	return "https://img.shields.io/badge/" + url.PathEscape(badgeLabel) + "-" + badgeMessage + "-" + badgeColor
}

// badgeSVG draws a self-contained flat badge (no external font or image).
func badgeSVG() string {
	// Widths sized for 11px Verdana/DejaVu Sans, the usual badge face.
	const lw, rw, h = 66, 52, 20
	w := lw + rw
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" role="img" aria-label="%s: %s">
<title>%s: %s</title>
<clipPath id="r"><rect width="%d" height="%d" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="%d" height="%d" fill="#14161C"/><rect x="%d" width="%d" height="%d" fill="#%s"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="%d" y="14">%s</text><text x="%d" y="14" font-weight="bold">%s</text></g>
</svg>
`, w, h, badgeLabel, badgeMessage, badgeLabel, badgeMessage, w, h, lw, h, lw, rw, h, badgeColor,
		lw/2, badgeLabel, lw+rw/2, badgeMessage)
}

// mustURL parses a link already checked by url.Parse.
func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return &url.URL{}
	}
	return u
}

type fndBadgeOut struct {
	Markdown string `json:"markdown"`
	HTML     string `json:"html"`
	RST      string `json:"rst"`
	ImageURL string `json:"image_url"`
	SVGPath  string `json:"svg_path,omitempty"`
}

// newBadgeCmd builds `kestiro badge` (DSK-008).
func newBadgeCmd(app *App) *cobra.Command {
	var format, svgPath, link string
	cmd := &cobra.Command{
		Use:   "badge",
		Short: "Print a README badge",
		Long: `Print a "secured by Kestiro" badge to paste into your README.

The badge is static: it shows no counts or results from your project. Use --svg to write the badge as a
local image file and link to that instead of an image host.`,
		Example: `  kestiro badge
  kestiro badge --format html
  kestiro badge --svg docs/kestiro-badge.svg`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if link == "" {
				link = badgeLink
			}
			if u, err := url.Parse(link); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return core.Usage("--link must be an http or https address")
			}
			img := badgeShieldsURL()
			out := fndBadgeOut{}
			if svgPath != "" {
				if !strings.HasSuffix(strings.ToLower(svgPath), ".svg") {
					return core.Usage("--svg must name a .svg file")
				}
				if err := fndWriteFile(svgPath, []byte(badgeSVG())); err != nil {
					return err
				}
				out.SVGPath = svgPath
				img = findings.URIPath(filepath.ToSlash(svgPath))
			}
			// Spaces and parentheses would end a Markdown link early.
			link = mustURL(link).String()
			mdEsc := strings.NewReplacer(" ", "%20", "(", "%28", ")", "%29")
			alt := "Secured by Kestiro"
			out.ImageURL = img
			out.Markdown = fmt.Sprintf("[![%s](%s)](%s)", alt, mdEsc.Replace(img), mdEsc.Replace(link))
			out.HTML = fmt.Sprintf(`<a href="%s"><img src="%s" alt="%s"></a>`, html.EscapeString(link), html.EscapeString(img), alt)
			out.RST = fmt.Sprintf(".. image:: %s\n   :target: %s\n   :alt: %s", img, link, alt)
			var snippet string
			switch strings.ToLower(format) {
			case "", "md", "markdown":
				snippet = out.Markdown
			case "html":
				snippet = out.HTML
			case "rst":
				snippet = out.RST
			case "url":
				snippet = out.ImageURL
			default:
				return core.Usage("--format must be markdown, html, rst or url")
			}
			return app.Print(out, func(w io.Writer) {
				if out.SVGPath != "" {
					fmt.Fprintf(app.Err, "Wrote %s. Paste this into your README:\n", out.SVGPath)
				}
				fmt.Fprintln(w, snippet)
			})
		},
	}
	cmd.Flags().StringVar(&format, "format", "markdown", "markdown, html, rst or url")
	cmd.Flags().StringVar(&svgPath, "svg", "", "also write the badge as a local SVG file and point the snippet at it")
	cmd.Flags().StringVar(&link, "link", "", "where the badge links to (default https://kestiro.io)")
	return cmd
}
