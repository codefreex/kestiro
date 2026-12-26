// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package placetest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// WordPress is a site with posts, pages, plugins and settings.
type WordPress struct {
	URL, User, Password string

	mu       sync.Mutex
	n        int
	Posts    map[string]map[string]map[string]any // posts or pages, id
	Plugins  map[string]map[string]any
	Settings map[string]any
	Users    []map[string]any
}

// NewWordPress starts a site.
func NewWordPress(t *testing.T) *WordPress {
	w := &WordPress{User: "owner", Password: "abcd efgh ijkl mnop", Posts: map[string]map[string]map[string]any{"posts": {}, "pages": {}},
		Plugins: map[string]map[string]any{}, Settings: map[string]any{"title": "My site", "description": "", "timezone": "UTC"},
		Users: []map[string]any{{"id": 1, "name": "owner", "roles": []string{"administrator"}}}}
	srv := httptest.NewServer(w)
	t.Cleanup(srv.Close)
	w.URL = srv.URL
	return w
}

// Add makes a post or page and returns its id.
func (w *WordPress) Add(object string, fields map[string]any) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strconv.Itoa(w.add(object, fields)["id"].(int))
}

func (w *WordPress) add(object string, fields map[string]any) map[string]any {
	w.n++
	m := map[string]any{"id": w.n, "status": "draft", "author": 1, "meta": map[string]any{}, "date": "2026-12-01T10:00:00"}
	if object == "pages" {
		m["parent"], m["menu_order"] = 0, 0
	} else {
		m["sticky"], m["categories"], m["tags"] = false, []any{}, []any{}
	}
	for _, k := range []string{"title", "content", "excerpt"} {
		m[k] = map[string]any{"raw": "", "rendered": ""}
	}
	w.Posts[object][strconv.Itoa(w.n)] = m
	w.set(m, fields)
	if m["slug"] == nil {
		m["slug"] = strings.ReplaceAll(strings.ToLower(fmt.Sprint(m["title"].(map[string]any)["raw"])), " ", "-")
	}
	return m
}

func (w *WordPress) set(m, fields map[string]any) {
	for k, v := range fields {
		switch k {
		case "id":
		case "title", "content", "excerpt":
			m[k] = map[string]any{"raw": v, "rendered": fmt.Sprintf("<p>%v</p>", v)}
		default:
			m[k] = v
		}
	}
	m["modified_gmt"] = time.Now().UTC().Format("2006-01-02T15:04:05")
}

// Edit changes a post or page as if somebody else did.
func (w *WordPress) Edit(object, id string, fields map[string]any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.set(w.Posts[object][id], fields)
}

// Raw is a text field of a post or page as it is edited; "" when it is gone
// or in the bin.
func (w *WordPress) Raw(object, id, field string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	m := w.Posts[object][id]
	if m == nil || m["status"] == "trash" {
		return ""
	}
	return fmt.Sprint(m[field].(map[string]any)["raw"])
}

func (w *WordPress) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	reply := func(status int, v any) {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		_ = json.NewEncoder(rw).Encode(v)
	}
	bad := func(status int, code string) { reply(status, map[string]any{"code": code, "message": code}) }
	if r.URL.Path == "/wp-json/" || r.URL.Path == "/wp-json" {
		reply(200, map[string]any{"name": "My site", "url": w.URL, "namespaces": []string{"wp/v2"}})
		return
	}
	u, p, _ := r.BasicAuth()
	if u != w.User || p != strings.ReplaceAll(w.Password, " ", "") {
		bad(401, "rest_not_logged_in")
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var in map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	object, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/wp-json/wp/v2/"), "/")
	switch object {
	case "users":
		if id == "me" {
			reply(200, w.Users[0])
			return
		}
		rw.Header().Set("X-WP-TotalPages", "1")
		reply(200, w.Users)
	case "settings":
		for k, v := range in {
			w.Settings[k] = v
		}
		reply(200, w.Settings)
	case "plugins":
		switch {
		case r.Method == http.MethodGet && id == "":
			out := []map[string]any{}
			for _, m := range w.Plugins {
				out = append(out, m)
			}
			sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["plugin"]) < fmt.Sprint(out[j]["plugin"]) })
			reply(200, out)
		case r.Method == http.MethodPost && id == "":
			slug := fmt.Sprint(in["slug"])
			m := map[string]any{"plugin": slug + "/" + slug, "name": slug, "status": in["status"], "version": "1.0"}
			w.Plugins[slug+"/"+slug] = m
			reply(201, m)
		case w.Plugins[id] == nil:
			bad(404, "rest_plugin_not_found")
		case r.Method == http.MethodPost || r.Method == http.MethodPut:
			w.Plugins[id]["status"] = in["status"]
			reply(200, w.Plugins[id])
		case r.Method == http.MethodDelete:
			if w.Plugins[id]["status"] == "active" {
				bad(400, "rest_cannot_delete_active_plugin")
				return
			}
			delete(w.Plugins, id)
			reply(200, map[string]any{"deleted": true})
		default:
			reply(200, w.Plugins[id])
		}
	case "posts", "pages":
		all := w.Posts[object]
		switch {
		case r.Method == http.MethodGet && id == "":
			var ids []int
			for k, m := range all {
				if m["status"] != "trash" {
					n, _ := strconv.Atoi(k)
					ids = append(ids, n)
				}
			}
			sort.Ints(ids)
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			page = max(page, 1)
			pages := (len(ids) + 99) / 100
			out := []map[string]any{}
			for i := (page - 1) * 100; i < min(page*100, len(ids)); i++ {
				out = append(out, all[strconv.Itoa(ids[i])])
			}
			rw.Header().Set("X-WP-TotalPages", strconv.Itoa(pages))
			reply(200, out)
		case r.Method == http.MethodPost && id == "":
			reply(201, w.add(object, in))
		case all[id] == nil:
			bad(404, "rest_post_invalid_id")
		case r.Method == http.MethodPost || r.Method == http.MethodPut:
			w.set(all[id], in)
			reply(200, all[id])
		case r.Method == http.MethodDelete:
			if r.URL.Query().Get("force") == "true" {
				delete(all, id)
				reply(200, map[string]any{"deleted": true})
				return
			}
			if all[id]["status"] == "trash" {
				bad(410, "rest_already_trashed")
				return
			}
			w.set(all[id], map[string]any{"status": "trash"})
			reply(200, all[id])
		default:
			reply(200, all[id])
		}
	default:
		bad(404, "rest_no_route")
	}
}
