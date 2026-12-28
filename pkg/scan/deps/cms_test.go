// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

func findIn(files map[string]string, pkgs ...Package) []CMSItem {
	var list []string
	for f := range files {
		list = append(list, f)
	}
	sort.Strings(list)
	return FindCMS(list, func(f string) ([]byte, error) {
		if c, ok := files[f]; ok {
			return []byte(c), nil
		}
		return nil, errors.New("missing")
	}, pkgs)
}

func TestREQ_DET019_FindsInstalledParts(t *testing.T) {
	got := findIn(map[string]string{
		"wp-includes/version.php":                                    "<?php\n/**\n * @global string $wp_version\n */\n$wp_version = '6.4.1';\n",
		"wp-content/plugins/contact-form-7/wp-contact-form-7.php":    "<?php\n/*\n * Plugin Name: Contact Form 7\n * Version: 5.8.3\n */\n",
		"wp-content/plugins/contact-form-7/includes/functions.php":   "<?php\n// Plugin Name: not this one\n// Version: 1\n",
		"wp-content/plugins/contact-form-7/uninstall.php":            "<?php\n",
		"wp-content/plugins/hello.php":                               "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/\n",
		"wp-content/themes/twentytwenty/style.css":                   "/*\nTheme Name: Twenty Twenty\nVersion: 2.2\n*/\n",
		"web/modules/contrib/webform/webform.info.yml":               "name: Webform\ntype: module\n\n# Information added by Drupal.org packaging script on 2024-01-01\nversion: '6.2.0'\nproject: 'webform'\n",
		"web/modules/contrib/webform/modules/ui/webform_ui.info.yml": "name: Webform UI\nversion: '6.2.0'\nproject: 'webform'\n",
		"web/modules/custom/shop/shop.info.yml":                      "name: Our shop\ntype: module\n",
		"web/core/lib/Drupal.php":                                    "<?php\nclass Drupal {\n  const VERSION = '10.1.4';\n}\n",
		"sites/all/modules/views/views.info":                         "name = Views\nversion = \"7.x-3.20\"\nproject = \"views\"\n",
		"administrator/manifests/files/joomla.xml":                   "<?xml version=\"1.0\"?>\n<extension type=\"file\">\n<name>files_joomla</name>\n<author>Joomla! Project</author>\n<version>4.2.7</version>\n</extension>",
		"administrator/components/com_shop/shop.xml":                 "<extension type=\"component\"><name>Shop</name><author>Someone</author><version>2.0.1</version></extension>",
		"administrator/components/com_shop/config.xml":               "<config><version>9</version></config>",
		"modules/mod_login/mod_login.xml":                            "<extension type=\"module\"><name>mod_login</name><author>Joomla! Project</author><version>3.0.0</version></extension>",
	}, Package{Ecosystem: Packagist, Name: "wpackagist-plugin/akismet", Version: "5.0", File: "composer.lock", Line: 7},
		Package{Ecosystem: Packagist, Name: "monolog/monolog", Version: "3.0"})
	var keys []string
	for _, c := range got {
		keys = append(keys, c.Key()+fmt.Sprintf("@%d", c.Line))
	}
	sort.Strings(keys)
	want := []string{
		"Drupal|core|drupal|10.1.4@3", "Drupal|module|views|7.x-3.20@2", "Drupal|module|webform|6.2.0@5",
		"Joomla|core|joomla|4.2.7@5", "Joomla|extension|com_shop|2.0.1@1",
		"WordPress|core|wordpress|6.4.1@5", "WordPress|plugin|akismet|5.0@7", "WordPress|plugin|contact-form-7|5.8.3@4", "WordPress|plugin|hello|1.7.2@4", "WordPress|theme|twentytwenty|2.2@3",
	}
	if strings.Join(keys, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(keys, "\n"), strings.Join(want, "\n"))
	}
	if u := got[0].Package().PURL(); !strings.HasPrefix(u, "pkg:generic/drupal/") {
		t.Error(u)
	}
}

func cve(id, text string, refs []string, match ...nvdMatch) map[string]any {
	var urls []map[string]string
	for _, r := range refs {
		urls = append(urls, map[string]string{"url": r})
	}
	c := map[string]any{"id": id, "descriptions": []map[string]string{{"lang": "en", "value": text}}, "references": urls,
		"metrics":    map[string]any{"cvssMetricV31": []any{map[string]any{"cvssData": map[string]any{"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}}},
		"weaknesses": []any{map[string]any{"description": []map[string]string{{"value": "CWE-434"}}}}}
	if len(match) > 0 {
		c["configurations"] = []any{map[string]any{"nodes": []any{map[string]any{"cpeMatch": match}}}}
	}
	return map[string]any{"cve": c}
}

// siteServer plays the public lists with a few entries in their real form.
func siteServer(t *testing.T, seen *[]string) *httptest.Server {
	t.Helper()
	send := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.URL.String())
		q := r.URL.Query()
		switch {
		case strings.HasPrefix(r.URL.Path, "/rest/json/cves"):
			var list []any
			switch {
			case q.Get("keywordSearch") == "Contact Form 7":
				list = []any{
					cve("CVE-1", "A flaw.", nil, nvdMatch{Vulnerable: true, Criteria: `cpe:2.3:a:rocklobster:contact_form_7:*:*:*:*:*:wordpress:*:*`, EndExcl: "5.8.4"}),
					cve("CVE-2", "An old flaw.", nil, nvdMatch{Vulnerable: true, Criteria: `cpe:2.3:a:rocklobster:contact_form_7:*:*:*:*:*:wordpress:*:*`, EndExcl: "5.3.2"}),
					cve("CVE-3", "The Redirection for Contact Form 7 plugin for WordPress is vulnerable in versions up to, and including, 9.0", []string{"https://plugins.trac.wordpress.org/browser/wpcf7-redirect/trunk/a.php"}),
					cve("CVE-4", "The Contact Form 7 plugin for WordPress is vulnerable in all versions up to, and including, 5.9 via a form.", []string{"https://plugins.trac.wordpress.org/changeset/305/contact-form-7/"}),
					cve("CVE-5", "The Contact Form 7 WordPress plugin before 5.9.5 does not check a value", nil),
					cve("CVE-6", "The Contact Form 7 plugin for WordPress has a problem.", nil),
					cve("CVE-7", "This issue affects Contact Form 7: from 6.0 through 6.1.", []string{"https://patchstack.com/database/wordpress/plugin/contact-form-7/vulnerability/x"}),
				}
			case strings.Contains(q.Get("cpeName"), "joomla"):
				list = []any{cve("CVE-8", "Joomla core", nil, nvdMatch{Vulnerable: true, Criteria: `cpe:2.3:a:joomla:joomla\!:*:*:*:*:*:*:*:*`, StartIncl: "4.0.0", EndIncl: "4.2.7"}),
					cve("CVE-9", "SQL injection in the Example component before 5.0 for Joomla!", nil, nvdMatch{Vulnerable: true, Criteria: `cpe:2.3:a:joomla:joomla\!:*:*:*:*:*:*:*:*`})}
			}
			send(w, map[string]any{"totalResults": len(list), "vulnerabilities": list})
		case r.URL.Path == "/core/stable-check/1.0/":
			send(w, map[string]string{"6.4.1": "insecure", "6.4.5": "outdated", "6.4.3": "insecure", "7.2": "latest"})
		case r.URL.Path == "/plugins/info/1.0/contact-form-7.json":
			send(w, map[string]string{"version": "6.2.6"})
		case r.URL.Path == "/plugins/info/1.0/display-widgets.json":
			w.WriteHeader(http.StatusNotFound)
			send(w, map[string]any{"error": "closed", "closed": true, "reason": "security-issue", "reason_text": "Security Issue"})
		case strings.HasPrefix(r.URL.Path, "/plugins/info/"):
			w.WriteHeader(http.StatusNotFound)
			send(w, map[string]string{"error": "Plugin not found."})
		case r.URL.Path == "/index.php":
			send(w, map[string]any{"success": true, "data": map[string]any{"items": []map[string]any{
				{"id": "7", "title": "Shop, 2.0.3, SQL Injection", "statusText": "Resolved", "vulnerable_version": "2.0.3", "patch_version": "2.0.4", "cve_id": "CVE-2018-1", "install_data": ""},
				{"id": "8", "title": "Shop Plus, 9.0, SQL Injection", "statusText": "Resolved", "vulnerable_version": "9.0"},
				{"id": "9", "title": "Shop", "statusText": "Resolved"},
			}}})
		case r.URL.Path == "/release-history/views/7.x":
			fmt.Fprint(w, `<project><releases>
<release><version>7.x-3.24</version><terms><term><name>Release type</name><value>Bug fixes</value></term></terms></release>
<release><version>7.x-3.23</version><terms><term><name>Release type</name><value>Security update</value></term></terms></release>
<release><version>7.x-3.20</version><terms><term><name>Release type</name><value>Insecure</value></term></terms></release></releases></project>`)
		case strings.HasPrefix(r.URL.Path, "/api/intelligence/"):
			if r.Header.Get("Authorization") != "Bearer test-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"a":{"id":"a","title":"Contact Form 7 <= 5.8.3 - Upload","cve":"CVE-1","cvss":{"vector":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H","score":7.2,"rating":"High"},"cwe":{"id":434},
"software":[{"type":"plugin","slug":"contact-form-7","affected_versions":{"* - 5.8.3":{"from_version":"*","from_inclusive":true,"to_version":"5.8.3","to_inclusive":true}},"patched_versions":["5.8.4"]}]},
"b":{"id":"b","title":"Old","software":[{"type":"plugin","slug":"contact-form-7","affected_versions":{"x":{"from_version":"1","from_inclusive":true,"to_version":"5.8.3","to_inclusive":false}}}]}}`)
		default:
			t.Errorf("unexpected question %s", r.URL)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func siteLists(srv *httptest.Server, cache string) *CMSLists {
	return &CMSLists{CacheDir: cache, NVD: srv.URL, WordPress: srv.URL, Wordfence: srv.URL, Joomla: srv.URL, Drupal: srv.URL, Window: time.Millisecond,
		OSV: Static{"Packagist|drupal/webform|6.2.0": {{ID: "DRUPAL-CONTRIB-2026-1", Severity: core.SevMedium, Fixed: []string{"6.2.12"}}}}}
}

func idsOf(a CMSAnswer) string {
	var ids []string
	for _, x := range a.Advisories {
		ids = append(ids, x.BestID())
	}
	return strings.Join(ids, " ")
}

func TestREQ_DET019_AdvisoriesFitTheInstalledVersion(t *testing.T) {
	var seen []string
	srv := siteServer(t, &seen)
	cf7 := CMSItem{System: "WordPress", Type: "plugin", Slug: "contact-form-7", Name: "Contact Form 7", Version: "5.8.3"}
	wp := CMSItem{System: "WordPress", Type: "core", Slug: "wordpress", Name: "WordPress", Version: "6.4.1"}
	closed := CMSItem{System: "WordPress", Type: "plugin", Slug: "display-widgets", Name: "Display Widgets", Version: "2.6"}
	own := CMSItem{System: "WordPress", Type: "plugin", Slug: "our-own", Name: "Our own", Version: "1.0"}
	form := CMSItem{System: "Drupal", Type: "module", Slug: "webform", Name: "Webform", Version: "6.2.0"}
	views := CMSItem{System: "Drupal", Type: "module", Slug: "views", Name: "Views", Version: "7.x-3.20"}
	joomla := CMSItem{System: "Joomla", Type: "core", Slug: "joomla", Name: "Joomla", Version: "4.2.7"}
	shop := CMSItem{System: "Joomla", Type: "extension", Slug: "com_shop", Alias: "com_shop", Name: "Shop", Version: "2.0.1"}
	cache := t.TempDir()
	items := []CMSItem{cf7, wp, closed, own, form, views, joomla, shop}
	got, st := siteLists(srv, cache).Check(context.Background(), items)
	for c, want := range map[*CMSItem]string{&cf7: "CVE-1 CVE-4 CVE-5", &wp: "WP-INSECURE-6.4.1", &closed: "", &own: "", &form: "DRUPAL-CONTRIB-2026-1", &views: "DRUPAL-INSECURE-views", &joomla: "CVE-8", &shop: "CVE-2018-1"} {
		if ids := idsOf(got[c.Key()]); ids != want {
			t.Errorf("%s: got %q, want %q", c.Name, ids, want)
		}
	}
	as := got[cf7.Key()].Advisories
	if as[0].FixFor("5.8.3") != "5.8.4" || as[1].LastAffected != "5.9" || as[2].FixFor("5.8.3") != "5.9.5" || as[0].Severity != core.SevCritical || as[0].CWEs[0] != "CWE-434" {
		t.Errorf("%+v", as)
	}
	if f := got[wp.Key()].Fix; f != "6.4.5" {
		t.Errorf("WordPress should move to 6.4.5, not %s", f)
	}
	if a := got[closed.Key()]; !a.ClosedForSecurity || a.Closed != "Security Issue" {
		t.Errorf("%+v", a)
	}
	if f := got[views.Key()].Advisories[0].Fixed; len(f) != 1 || f[0] != "7.x-3.23" {
		t.Errorf("views: %v", f)
	}
	if n := strings.Join(st.Notes, "\n"); !strings.Contains(n, "1 advisories name an installed plugin") {
		t.Errorf("notes: %s", n)
	}

	// The second scan needs no network, and says so when something is missing.
	before := len(seen)
	again := siteLists(srv, cache)
	again.Offline = true
	got2, _ := again.Check(context.Background(), items)
	if len(seen) != before || idsOf(got2[cf7.Key()]) != "CVE-1 CVE-4 CVE-5" {
		t.Errorf("the cache was not used: %d questions, %s", len(seen)-before, idsOf(got2[cf7.Key()]))
	}
	other := cf7
	other.Name, other.Slug = "Never asked", "never-asked"
	if _, st := again.Check(context.Background(), []CMSItem{other}); st.Unchecked != 1 || len(st.Notes) == 0 {
		t.Errorf("an unknown plugin without a network must be reported: %+v", st)
	}
}

func TestREQ_DET019_WordfenceKey(t *testing.T) {
	var seen []string
	srv := siteServer(t, &seen)
	c := CMSItem{System: "WordPress", Type: "plugin", Slug: "contact-form-7", Name: "Contact Form 7", Version: "5.8.3"}
	l := siteLists(srv, "")
	l.WordfenceKey = "test-key"
	got, _ := l.Check(context.Background(), []CMSItem{c})
	if ids := idsOf(got[c.Key()]); ids != "CVE-1" || got[c.Key()].Advisories[0].Severity != core.SevHigh {
		t.Errorf("%q %+v", ids, got[c.Key()])
	}
	for _, u := range seen {
		if strings.Contains(u, "test-key") || strings.Contains(u, "/cves/") {
			t.Errorf("asked %s", u)
		}
	}
	// A refused key falls back to the public list and is never repeated.
	l.WordfenceKey = "wrong-key"
	got, st := l.Check(context.Background(), []CMSItem{c})
	if ids := idsOf(got[c.Key()]); ids != "CVE-1 CVE-4 CVE-5" || !strings.Contains(strings.Join(st.Notes, " "), "Wordfence") || strings.Contains(strings.Join(st.Notes, " "), "wrong-key") {
		t.Errorf("%q %v", ids, st.Notes)
	}
}

// TestREQ_DET019_PublicLists asks the real lists. It needs the network.
func TestREQ_DET019_PublicLists(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_NETWORK") == "" {
		t.Skip("set KESTIRO_TEST_NETWORK=1 to ask the public lists")
	}
	items := []CMSItem{
		{System: "WordPress", Type: "core", Slug: "wordpress", Name: "WordPress", Version: "5.8.1"},
		{System: "WordPress", Type: "plugin", Slug: "contact-form-7", Name: "Contact Form 7", Version: "5.3.1"},
		{System: "WordPress", Type: "plugin", Slug: "elementor", Name: "Elementor", Version: "3.5.0"},
		{System: "WordPress", Type: "plugin", Slug: "display-widgets", Name: "Display Widgets", Version: "2.6.3"},
		{System: "Drupal", Type: "core", Slug: "drupal", Name: "Drupal", Version: "9.0.0"},
		{System: "Drupal", Type: "module", Slug: "webform", Name: "Webform", Version: "8.x-5.10"},
		{System: "Drupal", Type: "module", Slug: "views", Name: "Views", Version: "7.x-3.10"},
		{System: "Joomla", Type: "core", Slug: "joomla", Name: "Joomla", Version: "4.2.7"},
		{System: "Joomla", Type: "extension", Slug: "com_kunena", Alias: "com_kunena", Name: "Kunena", Version: "5.0.10"},
	}
	l := &CMSLists{CacheDir: t.TempDir(), OSV: &OSV{CacheDir: t.TempDir()}}
	got, st := l.Check(context.Background(), items)
	t.Logf("notes %q", st.Notes)
	for _, c := range items {
		a := got[c.Key()]
		t.Logf("%s %s: closed %q, %d advisories: %s", c.Name, c.Version, a.Closed, len(a.Advisories), idsOf(a))
		if len(a.Advisories) == 0 && a.Closed == "" {
			t.Errorf("%s %s has public advisories, but none was found", c.Name, c.Version)
		}
		if c.Version == "5.8.1" && !strings.Contains(idsOf(a), "CVE-2022-21661") {
			t.Error("the SQL injection of January 2022 is missing")
		}
		for i, x := range a.Advisories {
			if i < 3 {
				t.Logf("    [%s] %s | fixed %v last %s", x.Severity, x.Summary, x.Fixed, x.LastAffected)
			}
		}
	}
}

// TestREQ_DET019_ListsThatDoNotAnswerLeavePartsUnchecked: a part whose list
// could not be read counts as not checked, so that a build does not pass on it.
func TestREQ_DET019_ListsThatDoNotAnswerLeavePartsUnchecked(t *testing.T) {
	srv := httptest.NewServer(nil)
	srv.Close()
	items := []CMSItem{
		{System: "WordPress", Type: "plugin", Slug: "contact-form-7", Name: "Contact Form 7", Version: "5.0"},
		{System: "Joomla", Type: "extension", Slug: "com_jce", Name: "JCE", Version: "2.0"},
		{System: "Drupal", Type: "core", Slug: "drupal", Name: "Drupal", Version: "7.50"},
	}
	if _, st := siteLists(srv, t.TempDir()).Check(context.Background(), items); st.Unchecked != 3 || st.Checked != 0 {
		t.Errorf("%+v", st)
	}
}

// manyParts are n plugins, and their list server that answers every question
// about them and counts the questions to NVD.
func manyParts(t *testing.T, n int, down ...string) ([]CMSItem, *CMSLists, map[string]int) {
	t.Helper()
	var items []CMSItem
	for i := range n {
		items = append(items, CMSItem{System: "WordPress", Type: "plugin", Slug: fmt.Sprintf("part-%d", i), Name: fmt.Sprintf("Part %d", i), Version: "1.0"})
	}
	asked := map[string]int{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, d := range down {
			if strings.HasPrefix(r.URL.Path, d) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		if q := r.URL.Query().Get("keywordSearch"); q != "" {
			mu.Lock()
			asked[q]++
			mu.Unlock()
		}
		fmt.Fprint(w, "{}")
	}))
	t.Cleanup(srv.Close)
	return items, siteLists(srv, t.TempDir()), asked
}

// TestREQ_DET019_ManyParts: the limit of questions in one scan is not a list
// that did not answer. What it leaves out is counted apart, comes first in the
// next scan, and is asked about at some time however the scans are spread.
func TestREQ_DET019_ManyParts(t *testing.T) {
	t.Run("with a key one scan is enough", func(t *testing.T) {
		items, l, asked := manyParts(t, 120)
		l.NVDKey, l.CacheDir = "test-key", ""
		if _, st := l.Check(context.Background(), items); st.Unchecked != 0 || st.Later != 0 || st.Checked != 120 || len(asked) != 120 {
			t.Errorf("%+v, %d questions", st, len(asked))
		}
	})
	t.Run("without a key the next scan goes on", func(t *testing.T) {
		items, l, asked := manyParts(t, 45)
		_, st := l.Check(context.Background(), items)
		if st.Later != 5 || st.Unchecked != 5 || st.Checked != 40 || !strings.Contains(strings.Join(st.Notes, " "), "NVD_API_KEY") {
			t.Errorf("first scan: %+v", st)
		}
		if _, st = l.Check(context.Background(), items); st.Later != 0 || st.Unchecked != 0 || len(st.Notes) != 0 {
			t.Errorf("second scan: %+v", st)
		}
		for q, n := range asked {
			if n != 1 {
				t.Errorf("%s was asked %d times", q, n)
			}
		}
	})
	t.Run("one scan a day reaches all of them", func(t *testing.T) {
		items, l, asked := manyParts(t, 100)
		for i := range items {
			items[i].System, items[i].Type = "Joomla", "extension"
		}
		later := []int{}
		for range 6 {
			_, st := l.Check(context.Background(), items)
			later = append(later, st.Later)
			files, _ := filepath.Glob(filepath.Join(l.CacheDir, "cms", "*"))
			for _, f := range files { // a day goes by
				fi, err := os.Stat(f)
				if err != nil {
					t.Fatal(err)
				}
				if at := fi.ModTime().Add(-24 * time.Hour); os.Chtimes(f, at, at) != nil {
					t.Fatal("the time of the stored answer could not be set")
				}
			}
			if len(later) == 6 && !strings.Contains(strings.Join(st.Notes, " "), "days old") {
				t.Errorf("old answers are not named: %q", st.Notes)
			}
		}
		if fmt.Sprint(later) != "[60 20 0 0 0 0]" || len(asked) != 100 {
			t.Errorf("left for later %v, %d parts asked", later, len(asked))
		}
		again := 0
		for _, n := range asked {
			if n > 1 {
				again++
			}
		}
		if again != 100 {
			t.Errorf("%d of 100 answers were renewed in 6 days", again)
		}
	})
	t.Run("a list that is down is no limit", func(t *testing.T) {
		items, l, _ := manyParts(t, 45, "/rest/json/cves")
		if _, st := l.Check(context.Background(), items); st.Later != 0 || st.Unchecked != 45 {
			t.Errorf("%+v", st)
		}
	})
}

// TestREQ_DET019_EachListCounts: when one of several lists cannot be read, its
// parts were not checked completely, also when the others answered.
func TestREQ_DET019_EachListCounts(t *testing.T) {
	wp, l, _ := manyParts(t, 3, "/plugins/info/")
	if _, st := l.Check(context.Background(), wp); st.Unchecked != 3 || st.Checked != 0 || st.Later != 0 {
		t.Errorf("the WordPress.org directory: %+v", st)
	}
	_, l, _ = manyParts(t, 0, "/index.php")
	if _, st := l.Check(context.Background(), []CMSItem{{System: "Joomla", Type: "extension", Slug: "com_jce", Name: "JCE", Version: "2.0"}}); st.Unchecked != 1 {
		t.Errorf("the Joomla list: %+v", st)
	}
	wp, l, _ = manyParts(t, 45, "/api/intelligence/")
	l.WordfenceKey = "test-key"
	if _, st := l.Check(context.Background(), wp); st.Unchecked != 45 || st.Later != 0 {
		t.Errorf("the Wordfence list: %+v", st)
	}
}
