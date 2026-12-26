// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package connectors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Websites, shops and payment accounts: what is in them, and what is wrong
// with how they are set up. Everything here only reads.

// SiteServices are the services that have an inventory.
var SiteServices = []string{"wordpress", "woocommerce", "shopify", "stripe"}

// IsSite reports whether a service is a website, shop or payment account.
func IsSite(id string) bool {
	for _, s := range SiteServices {
		if s == id {
			return true
		}
	}
	return false
}

// Site is a website, shop or payment account that Kestiro can read.
type Site struct {
	Service string
	Name    string
	URL     string
	Secret  string // as pasted: name:password, key:secret, token or key
}

// SiteReport is what one look at a site saw.
type SiteReport struct {
	Service string      `json:"service"`
	Name    string      `json:"name"`
	URL     string      `json:"url"`
	Account string      `json:"account"`
	Version string      `json:"version"`
	TakenAt time.Time   `json:"taken_at"`
	Items   []SiteItem  `json:"items"`
	Issues  []SiteIssue `json:"issues"`
	// NotRead names what the sign-in may not read.
	NotRead []string `json:"not_read"`
	// Checks is how many questions were asked.
	Checks int `json:"checks"`
}

// SiteItem is one thing in the inventory.
type SiteItem struct {
	Kind    string `json:"kind"` // plugin, theme, person, message, right, payment, count
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	State   string `json:"state,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// SiteIssue is one thing that is wrong.
type SiteIssue struct {
	Rule     string        `json:"rule"`
	Title    string        `json:"title"`
	On       string        `json:"on"`
	Why      string        `json:"why"`
	Fix      string        `json:"fix"`
	Severity core.Severity `json:"severity"`
	CWE      string        `json:"-"`
}

func pair(token, what string) (string, string, error) {
	a, b, ok := strings.Cut(strings.TrimSpace(token), ":")
	if a, b = strings.TrimSpace(a), strings.TrimSpace(b); !ok || a == "" || b == "" {
		return "", "", fmt.Errorf("%w: write it as %s", ErrInvalid, what)
	}
	return a, b, nil
}

func basic(a, b string) map[string]string {
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(a+":"+b))}
}

func (s Site) headers() (map[string]string, error) {
	switch s.Service {
	case "wordpress":
		a, b, err := pair(s.Secret, "user name:application password")
		return basic(a, strings.ReplaceAll(b, " ", "")), err
	case "woocommerce":
		a, b, err := pair(s.Secret, "consumer key:consumer secret")
		return basic(a, b), err
	case "shopify":
		return map[string]string{"X-Shopify-Access-Token": s.Secret}, nil
	case "stripe":
		if strings.HasPrefix(s.Secret, "pk_") {
			return nil, fmt.Errorf("%w: this is Stripe's publishable key; use a restricted key", ErrInvalid)
		}
		return map[string]string{"Authorization": "Bearer " + s.Secret, "Stripe-Version": "2024-06-20"}, nil
	}
	return nil, ErrUnknown
}

const shopifyVersion = rewind.DefaultShopifyAPIVersion

func checkSite(id, path, field string) func(context.Context, *http.Client, string, string) (string, error) {
	return func(ctx context.Context, hc *http.Client, base, token string) (string, error) {
		h, err := Site{Service: id, Secret: token}.headers()
		if err != nil {
			return "", err
		}
		var out any
		if err := call(ctx, hc, "GET", base+path, nil, h, &out); err != nil {
			return "", err
		}
		return dig(out, field), nil
	}
}

// checkStripe accepts restricted keys that may not read the account.
func checkStripe(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	h, err := Site{Service: "stripe", Secret: token}.headers()
	if err != nil {
		return "", err
	}
	mode := "live payments"
	if rewind.StripeTestKey(token) {
		mode = "test payments"
	}
	var out any
	if err := call(ctx, hc, "GET", base+"/v1/account", nil, h, &out); err == nil {
		for _, f := range []string{"business_profile.name", "settings.dashboard.display_name", "email", "id"} {
			if v := dig(out, f); v != "" {
				return v + " (" + mode + ")", nil
			}
		}
		return mode, nil
	}
	if err := call(ctx, hc, "GET", base+"/v1/charges?limit=1", nil, h, &out); err != nil {
		return "", err
	}
	return mode, nil
}

// SourceOf makes the sign-in of a connected site into a place whose changes
// are recorded, so that they can be undone.
func SourceOf(s Site) (rewind.StoreSource, error) {
	src := rewind.StoreSource{Name: s.Name, URL: s.URL}
	var err error
	switch s.Service {
	case "wordpress":
		src.Kind = rewind.StoreWordPress
		src.Key, src.Secret, err = pair(s.Secret, "user name:application password")
	case "woocommerce":
		src.Kind = rewind.StoreWooCommerce
		src.Key, src.Secret, err = pair(s.Secret, "consumer key:consumer secret")
	case "shopify":
		src.Kind, src.Token = rewind.StoreShopify, s.Secret
	case "stripe":
		src.Kind, src.Key = rewind.StoreStripe, s.Secret
	default:
		err = ErrUnknown
	}
	return src, err
}

// SiteFrom reads the sign-in of a recorded place.
func SiteFrom(src rewind.StoreSource) (Site, bool) {
	s := Site{Name: src.Name, URL: strings.TrimRight(src.URL, "/")}
	if s.URL != "" && !strings.Contains(s.URL, "://") {
		s.URL = "https://" + s.URL
	}
	switch src.Kind {
	case rewind.StoreWordPress:
		s.Service, s.Secret = "wordpress", src.Key+":"+src.Secret
	case rewind.StoreWooCommerce:
		s.Service, s.Secret = "woocommerce", src.Key+":"+src.Secret
	case rewind.StoreShopify:
		s.Service, s.Secret = "shopify", src.Token
	case rewind.StoreStripe:
		s.Service, s.Secret = "stripe", src.Key
		if s.Secret == "" {
			s.Secret = src.Token
		}
		if s.URL == "" {
			s.URL = rewind.StripeAddress
		}
	default:
		return s, false
	}
	return s, true
}

// Site returns the sign-in of a connected website, shop or payment account.
func (st *Store) Site(ctx context.Context, id string) (Site, error) {
	if !IsSite(id) {
		return Site{}, ErrUnknown
	}
	v, err := st.Get(ctx, id)
	if err != nil {
		return Site{}, err
	}
	secret, err := st.Secret(ctx, id)
	if err != nil {
		return Site{}, err
	}
	base := st.BaseURL(ctx, id)
	name := v.Name
	if u, err := url.Parse(base); err == nil && id != "stripe" {
		name += " " + u.Host
	}
	return Site{Service: id, Name: name, URL: base, Secret: secret}, nil
}

// LookOptions change how a site is looked at.
type LookOptions struct {
	HTTP *http.Client
	Now  func() time.Time
	// Versions is where the newest versions of WordPress plugins are asked;
	// empty asks nobody.
	Versions string
}

// WordPressVersions is the public list of WordPress itself.
const WordPressVersions = "https://api.wordpress.org"

type looker struct {
	Site
	o   LookOptions
	hc  *http.Client
	hdr map[string]string
	r   *SiteReport
	now time.Time
}

// LookAtSite reads the inventory of a site and checks how it is set up.
func LookAtSite(ctx context.Context, s Site, o LookOptions) (*SiteReport, error) {
	h, err := s.headers()
	if err != nil {
		return nil, err
	}
	l := &looker{Site: s, o: o, hc: o.HTTP, hdr: h, now: time.Now().UTC()}
	if l.hc == nil {
		l.hc = &http.Client{Timeout: 25 * time.Second}
	}
	if o.Now != nil {
		l.now = o.Now().UTC()
	}
	s.URL = strings.TrimRight(s.URL, "/")
	l.URL = s.URL
	l.r = &SiteReport{Service: s.Service, Name: s.Name, URL: s.URL, TakenAt: l.now, Items: []SiteItem{}, Issues: []SiteIssue{}, NotRead: []string{}}
	switch s.Service {
	case "wordpress":
		err = l.wordpress(ctx)
	case "woocommerce":
		err = l.woocommerce(ctx)
	case "shopify":
		err = l.shopify(ctx)
	case "stripe":
		err = l.stripe(ctx)
	}
	if err != nil {
		return nil, scrub(err, s.Secret)
	}
	sort.SliceStable(l.r.Issues, func(i, j int) bool { return l.r.Issues[i].Severity.Rank() > l.r.Issues[j].Severity.Rank() })
	return l.r, nil
}

func (l *looker) add(rule, title, on, why, fix string, sev core.Severity, cwe string) {
	l.r.Issues = append(l.r.Issues, SiteIssue{Rule: rule, Title: title, On: on, Why: why, Fix: fix, Severity: sev, CWE: cwe})
}

func (l *looker) item(kind, name, version, state, detail string) {
	l.r.Items = append(l.r.Items, SiteItem{Kind: kind, Name: name, Version: version, State: state, Detail: detail})
}

// get reads a page with the sign-in. What may not be read is noted under a
// name, and is no reason to stop.
func (l *looker) get(ctx context.Context, path, what string, out any) bool {
	l.r.Checks++
	if err := l.read(ctx, l.URL+path, l.hdr, out); err != nil {
		l.r.NotRead = append(l.r.NotRead, what)
		return false
	}
	return true
}

func (l *looker) read(ctx context.Context, u string, hdr map[string]string, out any) error {
	b, code, err := l.fetch(ctx, u, hdr, 8<<20)
	if err != nil {
		return err
	}
	if code == 401 || code == 403 {
		return ErrRejected
	}
	if code != 200 {
		return fmt.Errorf("the service answered HTTP %d", code)
	}
	return json.Unmarshal(b, out)
}

func (l *looker) fetch(ctx context.Context, u string, hdr map[string]string, most int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "kestiro")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := l.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("could not reach the service: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, most))
	return b, resp.StatusCode, err
}

func words(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case map[string]any:
		if s := words(x["rendered"]); s != "" {
			return s
		}
		return words(x["raw"])
	}
	return fmt.Sprint(v)
}

func (l *looker) secure() {
	l.r.Checks++
	if strings.HasPrefix(l.URL, "http://") && !strings.Contains(l.URL, "://127.0.0.1") && !strings.Contains(l.URL, "://localhost") && !strings.Contains(l.URL, "://[::1]") {
		l.add("site-http", "The site is used without encryption", "address", "Passwords and orders travel readable for everybody on the way.", "Turn on HTTPS at your host and set the address of the site to https.", core.SevHigh, "CWE-319")
	}
}

// ---------------------------------------------------------------- WordPress

var (
	generator = regexp.MustCompile(`<generator>https?://wordpress\.org/\?v=([0-9][0-9.]*)`)
	tagText   = regexp.MustCompile(`<[^>]*>`)
)

func (l *looker) wordpress(ctx context.Context) error {
	base := l.URL + "/wp-json"
	var root map[string]any
	if err := l.read(ctx, base+"/", nil, &root); err != nil {
		return fmt.Errorf("the site did not answer as WordPress: %w", err)
	}
	l.r.Account = words(root["name"])
	var me map[string]any
	if err := l.read(ctx, base+"/wp/v2/users/me?context=edit", l.hdr, &me); err != nil {
		return err
	}
	l.secure()
	admin := false
	for _, r := range anyList(me["roles"]) {
		admin = admin || r == "administrator"
	}
	if b, code, err := l.fetch(ctx, l.URL+"/feed/", nil, 1<<20); err == nil && code == 200 {
		if m := generator.FindSubmatch(b); m != nil {
			l.r.Version = string(m[1])
		}
	}
	if l.r.Version == "" {
		// Sites with plain links have the feed elsewhere.
		if b, code, err := l.fetch(ctx, l.URL+"/?feed=rss2", nil, 1<<20); err == nil && code == 200 {
			if m := generator.FindSubmatch(b); m != nil {
				l.r.Version = string(m[1])
			}
		}
	}
	if l.r.Version != "" {
		l.item("site", "WordPress", l.r.Version, "", "")
		if v := l.newest(ctx, "core", ""); v != "" && older(l.r.Version, v) {
			sev := core.SevMedium
			if major(l.r.Version) != major(v) {
				sev = core.SevHigh
			}
			l.add("wordpress-old", "WordPress is not up to date", "WordPress", "The site runs "+l.r.Version+"; the newest is "+v+". Known holes in old versions are attacked by robots within days.", "Update WordPress under Dashboard, Updates. Make a backup first.", sev, "CWE-1104")
		}
	}
	var people []map[string]any
	if l.get(ctx, "/wp-json/wp/v2/users?context=edit&per_page=100", "the people", &people) {
		admins := 0
		for _, p := range people {
			roles := []string{}
			boss := false
			for _, r := range anyList(p["roles"]) {
				roles = append(roles, words(r))
				boss = boss || r == "administrator"
			}
			name := words(p["username"])
			l.item("person", name, "", strings.Join(roles, ", "), words(p["name"]))
			if !boss {
				continue
			}
			admins++
			if strings.EqualFold(name, "admin") || strings.EqualFold(name, "administrator") {
				l.add("wordpress-admin-name", "An administrator has a name everybody guesses", name, "Robots try passwords for the name "+name+" on every WordPress site.", "Create an administrator with another name, give it the content of this one, and delete this one.", core.SevLow, "CWE-1392")
			}
			var pws []map[string]any
			if l.get(ctx, "/wp-json/wp/v2/users/"+words(p["id"])+"/application-passwords", "the application passwords of "+name, &pws) {
				for _, w := range pws {
					last := words(w["last_used"])
					at, _ := time.Parse("2006-01-02T15:04:05", last)
					made, _ := time.Parse("2006-01-02T15:04:05", words(w["created"]))
					l.item("key", words(w["name"]), "", "", "application password of "+name)
					if d := l.now.Sub(orTime(at, made)); d > 180*24*time.Hour && !made.IsZero() {
						l.add("wordpress-old-key", "A password for programs is not used any more", words(w["name"]), fmt.Sprintf("This application password of %s was last used %d days ago. It still opens the site.", name, int(d.Hours()/24)), "Revoke it in the profile of "+name+", under Application Passwords.", core.SevMedium, "CWE-262")
					}
				}
			}
		}
		if admins > 3 {
			l.add("wordpress-many-admins", "Many people may do everything", "administrators", fmt.Sprintf("%d people are administrators. Whoever gets the password of one of them owns the site.", admins), "Make those who only write into editors or authors.", core.SevMedium, "CWE-250")
		}
	}
	var plugins []map[string]any
	if l.get(ctx, "/wp-json/wp/v2/plugins", "the plugins", &plugins) {
		for _, p := range plugins {
			name, ver, state := tagText.ReplaceAllString(words(p["name"]), ""), words(p["version"]), words(p["status"])
			slug, _, _ := strings.Cut(words(p["plugin"]), "/")
			on := state == "active" || state == "network-active"
			if on {
				l.item("plugin", name, ver, "on", slug)
			} else {
				l.item("plugin", name, ver, "off", slug)
				l.add("wordpress-unused-plugin", "A plugin that is off is still there", slug, name+" is turned off, but its files are on the server. Holes in them can often be used anyway.", "Delete the plugin if nobody needs it.", core.SevLow, "CWE-1104")
			}
			if v := l.newest(ctx, "plugin", slug); v != "" && older(ver, v) {
				sev := core.SevMedium
				if on && major(ver) != major(v) {
					sev = core.SevHigh
				}
				l.add("wordpress-old-plugin", "A plugin is not up to date", slug, name+" is at "+ver+"; the newest is "+v+". Most broken into WordPress sites were entered through an old plugin.", "Update it under Plugins, or turn on automatic updates for it.", sev, "CWE-1104")
			}
		}
	}
	var themes []map[string]any
	if l.get(ctx, "/wp-json/wp/v2/themes?context=edit", "the themes", &themes) {
		for _, t := range themes {
			state := "off"
			if words(t["status"]) == "active" {
				state = "on"
			}
			l.item("theme", words(t["name"]), words(t["version"]), state, words(t["stylesheet"]))
		}
	}
	for _, t := range [][2]string{{"https-status", "HTTPS"}, {"background-updates", "automatic updates"}} {
		var h map[string]any
		if l.get(ctx, "/wp-json/wp-site-health/v1/tests/"+t[0], "the health of "+t[1], &h) && words(h["status"]) != "good" && !(t[0] == "https-status" && strings.HasPrefix(l.URL, "http://")) {
			sev := core.SevLow
			if words(h["status"]) == "critical" {
				sev = core.SevMedium
			}
			l.add("wordpress-health-"+t[0], "WordPress warns about "+t[1], t[1], strings.TrimSpace(tagText.ReplaceAllString(words(h["label"])+". "+words(h["description"]), " ")), "Open Tools, Site Health in WordPress; it says what to change.", sev, "CWE-16")
		}
	}
	if !admin {
		l.r.NotRead = append(l.r.NotRead, "the site from outside (the sign-in is not an administrator)")
		return nil
	}
	// What a stranger sees: four pages, read once.
	l.r.Checks += 4
	var open []map[string]any
	if err := l.read(ctx, base+"/wp/v2/users", nil, &open); err == nil && len(open) > 0 {
		var n []string
		for _, p := range open {
			n = append(n, words(p["slug"]))
		}
		l.add("wordpress-names", "Anybody can read who writes on the site", "user list", "The names "+strings.Join(n[:min(len(n), 5)], ", ")+" are public. Robots use them to try passwords.", "Close the user list for strangers with a security plugin, and use two-step sign-in.", core.SevLow, "CWE-200")
	}
	if b, code, err := l.fetch(ctx, l.URL+"/xmlrpc.php", nil, 4096); err == nil && (code == 405 || code == 200) && strings.Contains(string(b), "XML-RPC server accepts POST") {
		l.add("wordpress-xmlrpc", "An old sign-in door is open", "xmlrpc.php", "xmlrpc.php lets robots try hundreds of passwords in one request.", "Turn XML-RPC off, unless the phone app or Jetpack of this site needs it.", core.SevMedium, "CWE-307")
	}
	if b, code, err := l.fetch(ctx, l.URL+"/wp-content/debug.log", nil, 4096); err == nil && code == 200 && strings.Contains(string(b), "PHP ") {
		l.add("wordpress-debug-log", "The error log is public", "wp-content/debug.log", "Anybody can read the error log. It shows paths, queries and sometimes keys.", "Delete the file, and turn WP_DEBUG_LOG off or write the log outside the website.", core.SevHigh, "CWE-532")
	}
	if b, code, err := l.fetch(ctx, l.URL+"/wp-content/uploads/", nil, 4096); err == nil && code == 200 && strings.Contains(string(b), "Index of ") {
		l.add("wordpress-listing", "Anybody can list the uploaded files", "wp-content/uploads", "The server shows a list of all files, also those that no page links to.", "Turn directory listing off at your host (Options -Indexes).", core.SevMedium, "CWE-548")
	}
	return nil
}

func orTime(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	return a
}

func anyList(v any) []any { x, _ := v.([]any); return x }

func major(v string) string { m, _, _ := strings.Cut(v, "."); return m }

// older compares version numbers part by part.
func older(have, want string) bool {
	a, b := strings.Split(have, "."), strings.Split(want, ".")
	for i := range max(len(a), len(b)) {
		var x, y int
		if i < len(a) {
			x, _ = strconv.Atoi(leading(a[i]))
		}
		if i < len(b) {
			y, _ = strconv.Atoi(leading(b[i]))
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func leading(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// newest asks the public list for the newest version; "" when it is not
// asked or not known there.
func (l *looker) newest(ctx context.Context, what, slug string) string {
	if l.o.Versions == "" {
		return ""
	}
	if what == "core" {
		var out struct {
			Offers []struct {
				Version string `json:"version"`
			} `json:"offers"`
		}
		if err := l.read(ctx, l.o.Versions+"/core/version-check/1.7/", nil, &out); err != nil || len(out.Offers) == 0 {
			return ""
		}
		return out.Offers[0].Version
	}
	var out struct {
		Version string `json:"version"`
	}
	if slug == "" || l.read(ctx, l.o.Versions+"/plugins/info/1.2/?action=plugin_information&request[slug]="+url.QueryEscape(slug), nil, &out) != nil {
		return ""
	}
	return out.Version
}

// ---------------------------------------------------------------- WooCommerce

func (l *looker) woocommerce(ctx context.Context) error {
	base := "/wp-json/wc/v3/"
	var first []map[string]any
	if err := l.read(ctx, l.URL+base+"products?per_page=1", l.hdr, &first); err != nil {
		return err
	}
	l.secure()
	var st map[string]any
	if l.get(ctx, base+"system_status", "the state of the shop", &st) {
		env, _ := st["environment"].(map[string]any)
		l.r.Version, l.r.Account = words(env["version"]), words(env["site_url"])
		l.item("site", "WooCommerce", words(env["version"]), "", "")
		l.item("site", "WordPress", words(env["wp_version"]), "", "")
		l.item("site", "PHP", words(env["php_version"]), "", "")
		if v := words(env["php_version"]); v != "" && older(v, "8.2") {
			l.add("shop-old-php", "The server runs a PHP version without security updates", "PHP", "PHP "+v+" no longer gets repairs for security holes.", "Ask your host to move the site to a supported PHP version. Try it on a copy first.", core.SevMedium, "CWE-1104")
		}
		if sec, ok := st["security"].(map[string]any); ok {
			if sec["secure_connection"] == false && !strings.Contains(l.URL, "://127.0.0.1") && !strings.Contains(l.URL, "://localhost") {
				l.add("shop-http", "The shop is not on HTTPS everywhere", "shop pages", "WooCommerce says that the pages of the shop are not all encrypted.", "Set both addresses under Settings, General to https.", core.SevHigh, "CWE-319")
			}
			if sec["hide_errors"] == false {
				l.add("shop-errors", "Visitors see program errors", "error messages", "Errors of the program are shown to visitors. They tell attackers paths and versions.", "Turn display_errors off at your host.", core.SevMedium, "CWE-209")
			}
		}
		for _, k := range []string{"active_plugins", "inactive_plugins"} {
			for _, x := range anyList(st[k]) {
				p, _ := x.(map[string]any)
				name, ver, latest := words(p["name"]), words(p["version"]), words(p["version_latest"])
				state := "on"
				if k == "inactive_plugins" {
					state = "off"
				}
				slug, _, _ := strings.Cut(words(p["plugin"]), "/")
				l.item("plugin", name, ver, state, slug)
				if latest != "" && older(ver, latest) {
					sev := core.SevMedium
					if major(ver) != major(latest) {
						sev = core.SevHigh
					}
					l.add("shop-old-plugin", "A plugin of the shop is not up to date", slug, name+" is at "+ver+"; the newest is "+latest+".", "Update it under Plugins after a backup.", sev, "CWE-1104")
				}
			}
		}
	}
	var hooks []map[string]any
	if l.get(ctx, base+"webhooks?per_page=100", "the messages to other systems", &hooks) {
		for _, h := range hooks {
			l.hook("shop", words(h["name"]), words(h["delivery_url"]), words(h["status"]) == "active", words(h["topic"]))
		}
	}
	var pay []map[string]any
	if l.get(ctx, base+"payment_gateways", "the ways to pay", &pay) {
		for _, g := range pay {
			if g["enabled"] != true {
				continue
			}
			set, _ := g["settings"].(map[string]any)
			tm, _ := set["testmode"].(map[string]any)
			state := "on"
			if words(tm["value"]) == "yes" {
				state = "test"
				l.add("shop-test-payments", "The shop takes test payments", words(g["id"]), words(g["title"])+" is on in test mode: customers can order with test cards and never pay.", "Turn test mode off in the settings of this way to pay.", core.SevHigh, "CWE-840")
			}
			l.item("payment", words(g["title"]), "", state, words(g["id"]))
		}
	}
	return nil
}

// hook is a message that a service sends to an address.
func (l *looker) hook(prefix, name, to string, on bool, about string) {
	u, err := url.Parse(to)
	host := to
	if err == nil {
		host = u.Host
	}
	state := "on"
	if !on {
		state = "off"
	}
	l.item("message", host, "", state, about)
	if name == "" {
		name = host
	}
	if err == nil && u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		l.add(prefix+"-message-http", "Messages go out without encryption", host, "Messages about "+about+" go to "+host+" over http. They hold orders or customers, readable on the way.", "Give the message an address with https.", core.SevHigh, "CWE-319")
	}
	if !on {
		l.add(prefix+"-message-off", "A message to another system is turned off", name, "Messages about "+about+" to "+host+" are off, often after too many failures. The other system no longer hears of changes.", "Find out whether it is still needed: turn it on again, or delete it.", core.SevMedium, "CWE-778")
	}
}

// ---------------------------------------------------------------- Shopify

// shopifyWide are rights that a shop's connection rarely needs.
var shopifyWide = map[string]string{"write_customers": "change customers", "write_themes": "change the shop's pages", "write_script_tags": "put programs into the shop's pages", "write_users": "change staff", "read_all_orders": "read every order ever made",
	"write_payment_gateways": "change how customers pay", "write_payment_sessions": "take payments", "write_shipping": "change shipping", "write_files": "change files", "write_checkouts": "change checkouts", "write_gift_cards": "make gift cards"}

func (l *looker) shopify(ctx context.Context) error {
	api := "/admin/api/" + shopifyVersion + "/"
	var shop struct {
		Shop map[string]any `json:"shop"`
	}
	if err := l.read(ctx, l.URL+api+"shop.json", l.hdr, &shop); err != nil {
		return err
	}
	l.secure()
	l.r.Account = words(shop.Shop["name"])
	l.item("site", words(shop.Shop["myshopify_domain"]), "", words(shop.Shop["plan_name"]), words(shop.Shop["currency"]))
	if shop.Shop["force_ssl"] == false {
		l.add("shopify-http", "The shop is not on HTTPS everywhere", "shop pages", "The shop may be opened without encryption.", "Turn on the SSL certificate under Settings, Domains.", core.SevHigh, "CWE-319")
	}
	var scopes struct {
		List []struct {
			Handle string `json:"handle"`
		} `json:"access_scopes"`
	}
	if l.get(ctx, "/admin/oauth/access_scopes.json", "the rights of the token", &scopes) {
		var wide []string
		for _, s := range scopes.List {
			l.item("right", s.Handle, "", "", shopifyWide[s.Handle])
			if w := shopifyWide[s.Handle]; w != "" {
				wide = append(wide, w)
			}
		}
		if len(wide) > 0 {
			l.add("shopify-rights", "The token may do more than it needs", "access token", "This token may "+strings.Join(wide, ", ")+". Whoever finds it may too.", "Take these rights from the custom app under Settings, Apps, unless something needs them.", core.SevMedium, "CWE-250")
		}
	}
	var hooks struct {
		List []map[string]any `json:"webhooks"`
	}
	if l.get(ctx, api+"webhooks.json?limit=250", "the messages to other systems", &hooks) {
		for _, h := range hooks.List {
			l.hook("shopify", words(h["topic"]), words(h["address"]), true, words(h["topic"]))
			if v := words(h["api_version"]); v != "" && len(v) == 7 {
				if t, err := time.Parse("2006-01", v); err == nil && l.now.Sub(t) > 365*24*time.Hour {
					l.add("shopify-old-version", "A message uses a version that Shopify no longer keeps", words(h["topic"]), "The message about "+words(h["topic"])+" uses version "+v+". Shopify keeps a version for a year and then changes the answers.", "Move the message to a current version.", core.SevLow, "CWE-1104")
				}
			}
		}
	}
	var scripts struct {
		List []map[string]any `json:"script_tags"`
	}
	if l.get(ctx, api+"script_tags.json?limit=250", "programs in the shop's pages", &scripts) {
		for _, s := range scripts.List {
			src := words(s["src"])
			u, _ := url.Parse(src)
			if u == nil {
				continue
			}
			l.item("script", u.Host, "", "on", u.Path)
			if u.Scheme == "http" {
				l.add("shopify-script-http", "The shop loads a program without encryption", u.Host, "Every visitor runs a program from "+u.Host+" that is loaded over http. Anybody on the way can change it.", "Load it over https, or remove it.", core.SevHigh, "CWE-829")
			}
		}
	}
	for _, c := range [][2]string{{"products", "products"}, {"orders", "orders"}, {"customers", "customers"}} {
		var n struct {
			Count float64 `json:"count"`
		}
		q := ""
		if c[0] == "orders" {
			q = "?status=any"
		}
		if l.get(ctx, api+c[0]+"/count.json"+q, "how many "+c[1]+" there are", &n) {
			l.item("count", c[1], "", words(n.Count), "")
		}
	}
	return nil
}

// ---------------------------------------------------------------- Stripe

func (l *looker) stripe(ctx context.Context) error {
	mode := "live payments"
	if rewind.StripeTestKey(l.Secret) {
		mode = "test payments"
	}
	l.r.Account = mode
	var one struct {
		Data []map[string]any `json:"data"`
	}
	if err := l.read(ctx, l.URL+"/v1/charges?limit=1", l.hdr, &one); err != nil {
		return err
	}
	l.r.Checks++
	if strings.HasPrefix(l.Secret, "sk_") {
		l.add("stripe-full-key", "Kestiro has a key that may do everything", "secret key", "This is a secret key of the whole account: it can refund, pay out and read every customer. Kestiro only reads, and undoes changes to customers, products and prices.",
			"Make a restricted key in Stripe with read access, and connect that one.", core.SevMedium, "CWE-250")
	}
	var acc map[string]any
	if l.get(ctx, "/v1/account", "the account", &acc) {
		if n := dig(acc, "business_profile.name"); n != "" {
			l.r.Account = n + " (" + mode + ")"
		}
		l.item("site", words(acc["id"]), "", words(acc["country"]), words(acc["default_currency"]))
		if mode == "live payments" {
			if acc["charges_enabled"] == false {
				l.add("stripe-no-payments", "Stripe does not take payments for this account", "account", "Stripe has turned payments off: "+orText(dig(acc, "requirements.disabled_reason"), "no reason given")+".", "Open Stripe; it says what is missing.", core.SevHigh, "CWE-840")
			}
			if acc["payouts_enabled"] == false {
				l.add("stripe-no-payouts", "Stripe does not pay out", "account", "Payments come in, but Stripe keeps them until something is settled.", "Open Stripe; it says what is missing.", core.SevHigh, "CWE-840")
			}
		}
	}
	var hooks struct {
		Data []map[string]any `json:"data"`
	}
	if l.get(ctx, "/v1/webhook_endpoints?limit=100", "the messages to other systems", &hooks) {
		for _, h := range hooks.Data {
			ev := []string{}
			for _, x := range anyList(h["enabled_events"]) {
				ev = append(ev, words(x))
			}
			about := "events"
			if len(ev) > 0 && len(ev) <= 3 {
				about = strings.Join(ev, ", ")
			}
			l.hook("stripe", "", words(h["url"]), words(h["status"]) == "enabled", about)
			if len(ev) == 1 && ev[0] == "*" {
				l.add("stripe-all-events", "A message sends everything", words(h["url"]), "This address gets every event of the account, with customers and payments it does not need.", "Choose only the events that the other side uses.", core.SevLow, "CWE-200")
			}
		}
	}
	var dis struct {
		Data []map[string]any `json:"data"`
	}
	if l.get(ctx, "/v1/disputes?limit=100", "the disputes", &dis) {
		for _, d := range dis.Data {
			if s := words(d["status"]); s != "needs_response" && s != "warning_needs_response" {
				continue
			}
			ed, _ := d["evidence_details"].(map[string]any)
			due, _ := ed["due_by"].(float64)
			left := time.Unix(int64(due), 0).Sub(l.now)
			why := "A customer disputes payment " + words(d["charge"]) + "."
			if due > 0 && left > 0 {
				why += fmt.Sprintf(" You can answer for %d more days; after that the money is lost.", int(left.Hours()/24))
			}
			l.add("stripe-dispute", "A disputed payment waits for your answer", words(d["id"]), why, "Answer it in Stripe with the order, the delivery and the messages of the customer.", core.SevHigh, "CWE-840")
		}
	}
	for _, c := range [][2]string{{"products", "products"}, {"customers", "customers"}} {
		var n struct {
			Data []map[string]any `json:"data"`
			More bool             `json:"has_more"`
		}
		if l.get(ctx, "/v1/"+c[0]+"?limit=100", "the "+c[1], &n) {
			s := strconv.Itoa(len(n.Data))
			if n.More {
				s = "more than 100"
			}
			l.item("count", c[1], "", s, "")
		}
	}
	return nil
}

func orText(a, b string) string {
	if a == "" {
		return b
	}
	return a
}
