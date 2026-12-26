// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// A careless shop in Go. prove.py attacks it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	protect "github.com/codefreex/kestiro/sdks/go"
	_ "github.com/lib/pq"
)

func main() {
	p, err := protect.New(protect.Options{})
	if err != nil {
		log.Fatal(err)
	}
	db, err := p.Open("postgres", os.Getenv("DATABASE_URL"), "postgres")
	if err != nil {
		log.Fatal(err)
	}
	db.SetMaxIdleConns(4)
	web := &http.Client{Transport: p.Transport(nil)}

	rows := func(ctx context.Context, sql string, args ...any) (string, error) {
		r, err := db.QueryContext(ctx, sql, args...)
		if err != nil {
			return "", err
		}
		defer r.Close()
		var out []string
		for r.Next() {
			var s string
			if err := r.Scan(&s); err != nil {
				return "", err
			}
			out = append(out, s)
		}
		return strings.Join(out, "\n"), r.Err()
	}
	get := func(ctx context.Context, url string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		res, err := web.Do(req)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return string(b), err
	}
	shop := map[string]func(ctx context.Context, q map[string]string) (string, error){
		"hello": func(_ context.Context, q map[string]string) (string, error) { return "Hello " + q["name"], nil },
		"items": func(ctx context.Context, q map[string]string) (string, error) {
			return rows(ctx, "SELECT name FROM items WHERE id = "+q["id"])
		},
		"find": func(ctx context.Context, q map[string]string) (string, error) {
			return rows(ctx, "SELECT name FROM items WHERE name = $1", q["name"])
		},
		"ping": func(ctx context.Context, q map[string]string) (string, error) {
			b, err := p.Command(ctx, "sh", "-c", "echo pinging "+q["host"]).Output()
			return string(b), err
		},
		"file": func(ctx context.Context, q map[string]string) (string, error) {
			b, err := p.ReadFile(ctx, filepath.Join(os.Getenv("DOCS"), q["name"]))
			return string(b), err
		},
		"fetch": func(ctx context.Context, q map[string]string) (string, error) { return get(ctx, q["url"]) },
		"partners": func(ctx context.Context, _ map[string]string) (string, error) {
			return get(ctx, os.Getenv("INSIDE")+"/partners")
		},
		"greet": func(ctx context.Context, q map[string]string) (string, error) {
			t, err := p.ParseText(ctx, "greet", "Hello "+q["name"])
			if err != nil {
				return "", err
			}
			var b strings.Builder
			err = t.Execute(&b, map[string]string{"Secret": "s1-secret"})
			return b.String(), err
		},
		"note": func(_ context.Context, q map[string]string) (string, error) { return "saved", nil },
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/{what}", func(w http.ResponseWriter, r *http.Request) {
		q := map[string]string{}
		if strings.Contains(r.Header.Get("Content-Type"), "json") {
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for k, v := range r.Form {
			q[k] = v[0]
		}
		fn := shop[r.PathValue("what")]
		if fn == nil {
			http.NotFound(w, r)
			return
		}
		out, err := fn(r.Context(), q)
		var blocked *protect.Blocked
		if errors.As(err, &blocked) {
			protect.WriteBlocked(w, r, blocked)
			return
		}
		if err != nil {
			http.Error(w, "something went wrong", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, out)
	})
	log.Fatal(http.ListenAndServe(":8000", p.Middleware(mux)))
}
