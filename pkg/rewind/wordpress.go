// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// WordPress talks to a WordPress site's REST API (wp/v2) with an application
// password. Posts and pages are read as they are edited, not as they are
// shown, so what is written back is what was there.
type WordPress struct {
	h *storeHTTP
}

// SiteSettings is the id of the one row of a site's settings.
const SiteSettings = "site"

// NewWordPress builds the connector. Key is the user name, Secret an
// application password of that user.
func NewWordPress(cfg StoreConfig) (*WordPress, error) {
	u, err := parseStoreURL(cfg.URL, StoreWordPress.Label())
	if err != nil {
		return nil, err
	}
	if cfg.Key == "" || cfg.Secret == "" {
		return nil, errors.New("WordPress needs a user name and an application password of that user")
	}
	c := cfg.HTTP
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	secret := strings.ReplaceAll(cfg.Secret, " ", "") // WordPress shows it in groups of four
	return &WordPress{h: &storeHTTP{base: u, client: c, label: StoreWordPress.Label(), auth: func(r *http.Request) { r.SetBasicAuth(cfg.Key, secret) }}}, nil
}

// Kind is wordpress.
func (w *WordPress) Kind() StoreKind { return StoreWordPress }

// Currency: a site itself has none.
func (w *WordPress) Currency(context.Context) (string, error) { return "USD", nil }

// Read reads any path of the site's REST API, for the inventory.
func (w *WordPress) Read(ctx context.Context, path string, q url.Values, out any) (http.Header, error) {
	return w.h.do(ctx, http.MethodGet, "/wp-json/"+strings.TrimPrefix(path, "/"), q, nil, out)
}

var wpEdit = url.Values{"context": {"edit"}}

func (w *WordPress) path(object, id string) (string, error) {
	if err := StoreWordPress.check(object); err != nil {
		return "", err
	}
	if object == ObjectSettings {
		if id != "" && id != SiteSettings {
			return "", errStoreNotFound
		}
		return "/wp-json/wp/v2/settings", nil
	}
	if id == "" {
		return "/wp-json/wp/v2/" + object, nil
	}
	if object != ObjectPlugins {
		if _, err := strconv.ParseUint(id, 10, 64); err != nil {
			return "", fmt.Errorf("%q is not a number of a %s", id, singular(object))
		}
	} else if strings.Contains(id, "..") || strings.ContainsAny(id, "?#%\\") {
		return "", fmt.Errorf("%q is not a plugin", id)
	}
	return "/wp-json/wp/v2/" + object + "/" + id, nil
}

// wpFields are the fields of a post or page that say what it is.
var wpFields = []string{"slug", "status", "author", "featured_media", "comment_status", "ping_status", "sticky", "template", "format", "categories", "tags", "password", "parent", "menu_order"}

func wpRow(object string, m map[string]any) (id string, r Row, trashed bool) {
	r = Row{}
	switch object {
	case ObjectSettings:
		for k, v := range m {
			if v != nil {
				r[k] = v
			}
		}
		return SiteSettings, r, false
	case ObjectPlugins:
		for _, k := range []string{"name", "status", "version"} {
			r[k] = m[k]
		}
		return idString(m["plugin"]), r, false
	}
	for _, k := range []string{"title", "content", "excerpt"} {
		if t, ok := m[k].(map[string]any); ok {
			r[k] = t["raw"]
		}
	}
	for _, k := range wpFields {
		if v, ok := m[k]; ok {
			r[k] = v
		}
	}
	if meta, ok := m["meta"].(map[string]any); ok && len(meta) > 0 {
		r["meta"] = meta
	}
	switch r["status"] {
	case "publish", "future", "private":
		r["date"] = m["date"] // that of a draft follows its last save
	}
	r["date_modified"] = m["modified_gmt"]
	return idString(m["id"]), r, r["status"] == "trash"
}

// Get reads one object. What is in the bin counts as removed.
func (w *WordPress) Get(ctx context.Context, object, id string) (Row, bool, error) {
	r, ok, trashed, err := w.get(ctx, object, id)
	return r, ok && !trashed, err
}

func (w *WordPress) get(ctx context.Context, object, id string) (r Row, ok, trashed bool, err error) {
	p, err := w.path(object, id)
	if err != nil {
		return nil, false, false, err
	}
	var m map[string]any
	if _, err := w.h.do(ctx, http.MethodGet, p, wpEdit, nil, &m); err != nil {
		if errors.Is(err, errStoreNotFound) {
			return nil, false, false, nil
		}
		return nil, false, false, err
	}
	_, r, trashed = wpRow(object, m)
	return r, true, trashed, nil
}

// List calls fn for every object.
func (w *WordPress) List(ctx context.Context, object string, fn func(id string, r Row) error) error {
	p, err := w.path(object, "")
	if err != nil {
		return err
	}
	if object == ObjectSettings {
		var m map[string]any
		if _, err := w.h.do(ctx, http.MethodGet, p, nil, nil, &m); err != nil {
			return err
		}
		id, r, _ := wpRow(object, m)
		return fn(id, r)
	}
	return w.list(ctx, object, p, url.Values{"status": {"any"}}, fn)
}

func (w *WordPress) list(ctx context.Context, object, p string, more url.Values, fn func(id string, r Row) error) error {
	q := url.Values{"context": {"edit"}}
	if object != ObjectPlugins {
		q = url.Values{"context": {"edit"}, "per_page": {"100"}, "orderby": {"id"}, "order": {"asc"}}
		for k, v := range more {
			q[k] = v
		}
	}
	for page := 1; ; page++ {
		if object != ObjectPlugins {
			q.Set("page", strconv.Itoa(page))
		}
		var rows []map[string]any
		h, err := w.h.do(ctx, http.MethodGet, p, q, nil, &rows)
		if err != nil {
			return err
		}
		for _, m := range rows {
			id, r, trashed := wpRow(object, m)
			if trashed {
				continue
			}
			if err := fn(id, r); err != nil {
				return err
			}
		}
		if n, err := strconv.Atoi(h.Get("X-WP-TotalPages")); err != nil || page >= n {
			return nil
		}
	}
}

func wpWrite(object string, fields Row) Row {
	out := Row{}
	for k, v := range fields {
		if storeReadOnly[k] || v == nil {
			continue
		}
		out[k] = v
	}
	if object == ObjectPlugins {
		out = Row{"status": fields["status"]}
	}
	return out
}

// Put writes fields of an object.
func (w *WordPress) Put(ctx context.Context, object, id string, fields Row, _ string) error {
	p, err := w.path(object, id)
	if err != nil {
		return err
	}
	body := wpWrite(object, fields)
	if len(body) == 0 {
		return nil
	}
	_, err = w.h.do(ctx, http.MethodPost, p, wpEdit, body, nil)
	return err
}

// Create takes a post or page out of the bin, or makes it again. A plugin is
// installed again from the WordPress plugin directory.
func (w *WordPress) Create(ctx context.Context, object string, fields Row, _ string) (string, error) {
	id := idString(fields["id"])
	if object == ObjectSettings {
		return "", &refusedErr{"a site always has settings"}
	}
	if id != "" {
		_, ok, trashed, err := w.get(ctx, object, id)
		if err != nil {
			return "", err
		}
		if ok && !trashed && object == ObjectPlugins {
			return id, w.Put(ctx, object, id, fields, "")
		}
		if ok && trashed {
			return id, w.Put(ctx, object, id, fields, "")
		}
	}
	p, err := w.path(object, "")
	if err != nil {
		return "", err
	}
	var m map[string]any
	if object == ObjectPlugins {
		slug, _, _ := strings.Cut(id, "/")
		if _, err := w.h.do(ctx, http.MethodPost, p, nil, Row{"slug": slug, "status": fields["status"]}, &m); err != nil {
			return "", &refusedErr{fmt.Sprintf("the plugin %s could not be installed again (%v); install it from your site's plugin page", slug, err)}
		}
		return idString(m["plugin"]), nil
	}
	// A request that was sent but not confirmed may have made it.
	if a, ok := createAttemptFrom(ctx); !ok || !a.first {
		q := url.Values{"status": {"any"}, "orderby": {"date"}, "order": {"desc"}}
		if !a.since.IsZero() {
			q.Set("modified_after", a.since.Add(-createLookupMargin).UTC().Format("2006-01-02T15:04:05"))
		}
		var found string
		if err := w.list(ctx, object, p, q, func(x string, r Row) error {
			if x != id && r["title"] == fields["title"] && r["content"] == fields["content"] && r["slug"] == fields["slug"] {
				found = x
			}
			return nil
		}); err != nil {
			return "", err
		}
		if found != "" {
			return found, nil
		}
	}
	if _, err := w.h.do(ctx, http.MethodPost, p, wpEdit, wpWrite(object, fields), &m); err != nil {
		return "", err
	}
	return idString(m["id"]), nil
}

// Delete moves a post or page to the bin, and removes a plugin.
func (w *WordPress) Delete(ctx context.Context, object, id, _ string) error {
	p, err := w.path(object, id)
	if err != nil {
		return err
	}
	q := url.Values{}
	switch object {
	case ObjectSettings:
		return &refusedErr{"a site always has settings"}
	case ObjectPlugins:
		if err := w.Put(ctx, object, id, Row{"status": "inactive"}, ""); err != nil {
			return err
		}
	default:
		if removalFrom(ctx) == removeOwnCopy {
			q.Set("force", "true")
		}
	}
	_, err = w.h.do(ctx, http.MethodDelete, p, q, nil, nil)
	if errors.Is(err, errStoreNotFound) {
		return nil
	}
	var e *storeError
	if errors.As(err, &e) && e.status == http.StatusNotImplemented {
		return &refusedErr{"this site has no bin, so what is removed cannot come back; remove it yourself if that is right"}
	}
	return err
}
