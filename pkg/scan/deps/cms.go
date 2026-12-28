// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"encoding/xml"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// CMSItem is an installed part of WordPress, Drupal or Joomla: the system
// itself, or a plugin, theme, module or extension.
type CMSItem struct {
	System  string `json:"system"` // WordPress, Drupal or Joomla
	Type    string `json:"type"`   // core, plugin, theme, module, extension
	Slug    string `json:"slug"`
	Name    string `json:"name"`
	Version string `json:"version"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	// Alias is a second name in lists, such as com_shop.
	Alias string `json:"-"`
}

// Key identifies one version of one part.
func (c CMSItem) Key() string { return c.System + "|" + c.Type + "|" + c.Slug + "|" + c.Version }

// Package is the entry for the list of components.
func (c CMSItem) Package() Package {
	name := c.Slug
	if c.Type != "core" {
		name = c.Type + "/" + c.Slug
	}
	return Package{Ecosystem: Ecosystem(c.System), Name: name, Version: c.Version, File: c.File, Line: c.Line, Direct: true}
}

// NewestVersion is the highest of some versions.
func NewestVersion(vs []string) string {
	best := ""
	for _, v := range vs {
		if v != "" && (best == "" || compareVersions(v, best) > 0) {
			best = v
		}
	}
	return best
}

// Ended is the day a release line stopped getting security fixes, or zero.
func (c CMSItem) Ended() time.Time {
	if c.Type != "core" {
		return time.Time{}
	}
	day := map[string]string{"Drupal 6": "2016-02-24", "Drupal 7": "2025-01-05", "Drupal 8": "2021-11-02", "Drupal 9": "2023-11-01", "Drupal 10": "2026-12-09",
		"Joomla 1": "2012-09-30", "Joomla 2": "2014-12-31", "Joomla 3": "2023-08-17", "Joomla 4": "2025-10-15"}[c.System+" "+major(c.Version)]
	t, _ := time.Parse("2006-01-02", day)
	return t
}

var (
	wpPluginRe = regexp.MustCompile(`^(?:.*/)?(?:wp-content|app|content)/(?:mu-)?plugins/(?:([^/]+)/)?([^/]+)\.php$`)
	wpThemeRe  = regexp.MustCompile(`^(?:.*/)?(?:wp-content|app|content)/themes/([^/]+)/style\.css$`)
	wpHeaderRe = regexp.MustCompile(`(?mi)^[ \t/*#@]*(Plugin Name|Theme Name|Version)\s*:\s*(.+?)\s*(?:\*/)?\s*$`)
	wpCoreRe   = regexp.MustCompile(`(?m)^\s*\$wp_version\s*=\s*['"]([\w.\-]+)['"]`)
	drupalInfo = regexp.MustCompile(`^(?:.*/)?(?:modules|themes|profiles)/(?:.+/)?([a-z0-9_]+)/([a-z0-9_]+)\.info(?:\.yml)?$`)
	drupalKey  = regexp.MustCompile(`(?m)^(name|version|project)\s*[:=]\s*['"]?([^'"\r\n]+?)['"]?\s*$`)
	drupalCore = regexp.MustCompile(`(?m)(?:const\s+VERSION\s*=\s*|define\(\s*'VERSION'\s*,\s*)'([\w.\-]+)'`)
	joomlaXML  = regexp.MustCompile(`^(?:.*/)?(?:administrator/components/com_[^/]+|components/com_[^/]+|modules/mod_[^/]+|plugins/[^/]+/[^/]+|templates/[^/]+|administrator/manifests/packages)/[^/]+\.xml$`)
)

func lineOf(text string, at int) int { return 1 + strings.Count(text[:at], "\n") }

// FindCMS lists the parts of content management systems among the files of
// a project. pkgs are its Composer packages.
func FindCMS(files []string, read func(string) ([]byte, error), pkgs []Package) []CMSItem {
	var out []CMSItem
	seen := map[string]bool{}
	add := func(c CMSItem) {
		c.Name, c.Version = strings.TrimSpace(c.Name), strings.TrimSpace(c.Version)
		if c.Name == "" {
			c.Name = c.Slug
		}
		if k := c.Key(); c.Version != "" && c.Slug != "" && !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	text := func(f string) string {
		b, err := read(f)
		if err != nil {
			return ""
		}
		if len(b) > 64<<10 {
			b = b[:64<<10]
		}
		return string(b)
	}
	header := func(f, want string) (name, version string, line int) {
		t := text(f)
		if len(t) > 8<<10 { // WordPress reads the same part
			t = t[:8<<10]
		}
		for _, m := range wpHeaderRe.FindAllStringSubmatchIndex(t, -1) {
			v := t[m[4]:m[5]]
			switch k := t[m[2]:m[3]]; {
			case strings.EqualFold(k, want) && name == "":
				name = v
			case strings.EqualFold(k, "Version") && version == "":
				version, line = v, lineOf(t, m[2])
			}
		}
		if name == "" {
			return "", "", 0
		}
		return name, version, line
	}
	// A project's own file stands above those of the modules inside it.
	files = append([]string(nil), files...)
	sort.SliceStable(files, func(i, j int) bool { return strings.Count(files[i], "/") < strings.Count(files[j], "/") })
	for _, f := range files {
		switch base := path.Base(f); {
		case strings.HasSuffix(f, "wp-includes/version.php"):
			if t := text(f); wpCoreRe.MatchString(t) {
				m := wpCoreRe.FindStringSubmatchIndex(t)
				add(CMSItem{System: "WordPress", Type: "core", Slug: "wordpress", Name: "WordPress", Version: t[m[2]:m[3]], File: f, Line: lineOf(t, m[2])})
			}
		case strings.HasSuffix(base, ".php") && wpPluginRe.MatchString(f):
			m := wpPluginRe.FindStringSubmatch(f)
			slug := m[1]
			if slug == "" {
				slug = m[2]
			}
			if name, v, line := header(f, "Plugin Name"); name != "" {
				add(CMSItem{System: "WordPress", Type: "plugin", Slug: slug, Name: name, Version: v, File: f, Line: line})
			}
		case base == "style.css" && wpThemeRe.MatchString(f):
			if name, v, line := header(f, "Theme Name"); name != "" {
				add(CMSItem{System: "WordPress", Type: "theme", Slug: wpThemeRe.FindStringSubmatch(f)[1], Name: name, Version: v, File: f, Line: line})
			}
		case strings.HasSuffix(f, "core/lib/Drupal.php") || strings.HasSuffix(f, "includes/bootstrap.inc"):
			if t := string(mustRead(read, f)); drupalCore.MatchString(t) {
				m := drupalCore.FindStringSubmatchIndex(t)
				add(CMSItem{System: "Drupal", Type: "core", Slug: "drupal", Name: "Drupal", Version: t[m[2]:m[3]], File: f, Line: lineOf(t, m[2])})
			}
		case drupalInfo.MatchString(f) && !strings.Contains("/"+f, "/core/"):
			t := text(f)
			got, line := map[string]string{}, 1
			for _, m := range drupalKey.FindAllStringSubmatchIndex(t, -1) {
				k := t[m[2]:m[3]]
				if got[k] = t[m[4]:m[5]]; k == "version" {
					line = lineOf(t, m[2])
				}
			}
			// The packaging of drupal.org adds the project. Modules inside
			// a project repeat it, so one entry is enough.
			if p := got["project"]; p != "" && p != "drupal" {
				add(CMSItem{System: "Drupal", Type: "module", Slug: p, Name: got["name"], Version: got["version"], File: f, Line: line})
			}
		case strings.HasSuffix(f, "administrator/manifests/files/joomla.xml"):
			if x := readManifest(text(f)); x.Version != "" {
				add(CMSItem{System: "Joomla", Type: "core", Slug: "joomla", Name: "Joomla", Version: x.Version, File: f, Line: x.line})
			}
		case strings.HasSuffix(base, ".xml") && joomlaXML.MatchString(f):
			x := readManifest(text(f))
			if x.Version == "" || strings.HasPrefix(x.Author, "Joomla! Project") {
				continue
			}
			dir := path.Base(path.Dir(f))
			if dir == "packages" {
				dir = strings.TrimSuffix(base, ".xml")
			}
			add(CMSItem{System: "Joomla", Type: "extension", Slug: dir, Alias: dir, Name: x.Name, Version: x.Version, File: f, Line: x.line})
		}
	}
	for _, p := range pkgs {
		if p.Ecosystem != Packagist {
			continue
		}
		for prefix, typ := range map[string]string{"wpackagist-plugin/": "plugin", "wpackagist-theme/": "theme", "wp-plugin/": "plugin", "wp-theme/": "theme"} {
			if slug, ok := strings.CutPrefix(p.Name, prefix); ok {
				add(CMSItem{System: "WordPress", Type: typ, Slug: slug, Name: strings.ReplaceAll(slug, "-", " "), Version: strings.TrimPrefix(p.Version, "v"), File: p.File, Line: p.Line})
			}
		}
		switch p.Name {
		case "johnpbloch/wordpress-core", "johnpbloch/wordpress", "roots/wordpress-no-content", "roots/wordpress":
			add(CMSItem{System: "WordPress", Type: "core", Slug: "wordpress", Name: "WordPress", Version: strings.TrimPrefix(p.Version, "v"), File: p.File, Line: p.Line})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].System+out[i].Slug < out[j].System+out[j].Slug })
	return out
}

func mustRead(read func(string) ([]byte, error), f string) []byte {
	b, _ := read(f)
	return b
}

type joomlaManifest struct {
	XMLName xml.Name
	Name    string `xml:"name"`
	Version string `xml:"version"`
	Author  string `xml:"author"`
	line    int
}

func readManifest(t string) joomlaManifest {
	var x joomlaManifest
	d := xml.NewDecoder(strings.NewReader(t))
	d.Strict = false
	if d.Decode(&x) != nil || x.XMLName.Local != "extension" && x.XMLName.Local != "install" {
		return joomlaManifest{}
	}
	x.Name, x.Version, x.Author = strings.TrimSpace(x.Name), strings.TrimSpace(x.Version), strings.TrimSpace(x.Author)
	x.line = 1
	if i := strings.Index(t, "<version>"); i >= 0 {
		x.line = lineOf(t, i)
	}
	return x
}

// HasCMS says whether a folder looks like an installed WordPress, Drupal or
// Joomla.
func HasCMS(fsys fs.FS) string {
	fsys = newInside(fsys)
	for name, files := range map[string][]string{
		"WordPress": {"wp-includes/version.php", "wp-content/plugins", "wp-content/themes", "web/app/plugins"},
		"Drupal":    {"core/lib/Drupal.php", "web/core/lib/Drupal.php", "includes/bootstrap.inc", "sites/all/modules", "modules/contrib", "web/modules/contrib"},
		"Joomla":    {"administrator/manifests/files/joomla.xml", "administrator/components"},
	} {
		for _, f := range files {
			if _, err := fs.Stat(fsys, f); err == nil {
				return name
			}
		}
	}
	return ""
}

// drupalComposerVersion turns 8.x-1.2 into 1.2.0, the form of the advisory
// list.
func drupalComposerVersion(v string) (string, bool) {
	if strings.HasPrefix(v, "6.x-") || strings.HasPrefix(v, "7.x-") {
		return "", false
	}
	if i := strings.Index(v, ".x-"); i > 0 {
		core, pre, _ := strings.Cut(v[i+3:], "-")
		if strings.Count(core, ".") == 1 {
			core += ".0"
		}
		if pre != "" {
			core += "-" + pre
		}
		return core, true
	}
	return v, true
}

// squash keeps letters and digits, in lower case.
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return -1
	}, s)
}
