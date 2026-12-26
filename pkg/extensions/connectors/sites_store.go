// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package connectors

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("connectors", 2, `
CREATE TABLE connector_sites(
	id            TEXT PRIMARY KEY,
	report_sealed TEXT NOT NULL,
	problem       TEXT NOT NULL DEFAULT '',
	looked_at     TEXT NOT NULL
);`)
}

// SiteState is a website, shop or payment account with its last look.
type SiteState struct {
	ID          string `json:"id"`
	Service     string `json:"service"`
	ServiceName string `json:"service_name"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	// Connected is set when it is connected under Integrations; Recorded is
	// the name under which its changes are recorded, so they can be undone.
	Connected bool        `json:"connected"`
	Recorded  string      `json:"recorded"`
	Report    *SiteReport `json:"report"`
	// Problem says why the last look failed.
	Problem  string     `json:"problem"`
	LookedAt *time.Time `json:"looked_at"`

	site Site
}

func siteID(s Site) string {
	host := strings.ToLower(s.URL)
	if u, err := url.Parse(s.URL); err == nil {
		host = strings.ToLower(u.Host + strings.TrimRight(u.Path, "/"))
	}
	who := ""
	if s.Service == "stripe" { // one address, many accounts
		who = s.Secret
	}
	h := sha256.Sum256([]byte(s.Service + "|" + host + "|" + who))
	return "site_" + hex.EncodeToString(h[:8])
}

// Sites lists the connected and the recorded websites, shops and payment
// accounts, each once.
func (st *Store) Sites(ctx context.Context) ([]SiteState, error) {
	l, err := rewind.OpenLocal(ctx, st.DB)
	if err != nil {
		return nil, err
	}
	out := []SiteState{}
	at := map[string]int{}
	add := func(s Site) *SiteState {
		id := siteID(s)
		if i, ok := at[id]; ok {
			return &out[i]
		}
		svc, _ := ByID(s.Service)
		at[id] = len(out)
		out = append(out, SiteState{ID: id, Service: s.Service, ServiceName: svc.Name, Name: s.Name, URL: s.URL, site: s})
		return &out[len(out)-1]
	}
	for _, id := range SiteServices {
		v, err := st.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if !v.Connected {
			continue
		}
		s, err := st.Site(ctx, id)
		if err != nil {
			return nil, err
		}
		add(s).Connected = true
	}
	places, err := l.Stores(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range places {
		if s, ok := SiteFrom(p); ok {
			x := add(s)
			x.Recorded = p.Name
			if !x.Connected {
				x.Name = p.Name
			}
		}
	}
	for i := range out {
		var sealed, when string
		err := st.DB.QueryRowContext(ctx, `SELECT report_sealed, problem, looked_at FROM connector_sites WHERE id=?`, out[i].ID).Scan(&sealed, &out[i].Problem, &when)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if t, err := time.Parse(time.RFC3339Nano, when); err == nil {
			out[i].LookedAt = &t
		}
		if sealed != "" {
			text, err := l.Unseal(sealed)
			if err != nil {
				return nil, err
			}
			var r SiteReport
			if err := json.Unmarshal([]byte(text), &r); err == nil {
				out[i].Report = &r
			}
		}
	}
	return out, nil
}

// SiteByID finds one of them by its id, its name or its service.
func (st *Store) SiteByID(ctx context.Context, ref string) (SiteState, error) {
	all, err := st.Sites(ctx)
	if err != nil {
		return SiteState{}, err
	}
	for _, f := range []func(SiteState) bool{func(s SiteState) bool { return s.ID == ref }, func(s SiteState) bool { return s.Recorded == ref || strings.EqualFold(s.Name, ref) }, func(s SiteState) bool { return s.Service == strings.ToLower(ref) }} {
		for _, s := range all {
			if f(s) {
				return s, nil
			}
		}
	}
	return SiteState{}, ErrUnknown
}

// LookAt reads a site now and keeps what it saw.
func (st *Store) LookAt(ctx context.Context, s SiteState, o LookOptions) (SiteState, error) {
	if o.HTTP == nil {
		o.HTTP = st.HTTP
	}
	if o.Now == nil {
		o.Now = st.Now
	}
	now := st.now()
	r, err := LookAtSite(ctx, s.site, o)
	if ctx.Err() != nil {
		return s, context.Cause(ctx)
	}
	l, lerr := rewind.OpenLocal(ctx, st.DB)
	if lerr != nil {
		return s, lerr
	}
	sealed := ""
	s.Problem, s.LookedAt = "", &now
	if err != nil {
		s.Problem = redact.String(err.Error())
	} else {
		s.Report = r
	}
	if s.Report != nil {
		b, merr := json.Marshal(s.Report)
		if merr != nil {
			return s, merr
		}
		if sealed, merr = l.Seal(string(b)); merr != nil {
			return s, merr
		}
	}
	if _, derr := st.DB.ExecContext(ctx, `INSERT INTO connector_sites(id, report_sealed, problem, looked_at) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET report_sealed=excluded.report_sealed, problem=excluded.problem, looked_at=excluded.looked_at`, s.ID, sealed, s.Problem, now.Format(time.RFC3339Nano)); derr != nil {
		return s, fmt.Errorf("save the inventory: %w", derr)
	}
	return s, err
}

// Record starts recording the changes of a connected site with the sign-in
// that is there, so that they can be undone. It takes the first look.
func (st *Store) Record(ctx context.Context, s SiteState) (string, error) {
	if s.Recorded != "" {
		return s.Recorded, nil
	}
	src, err := SourceOf(s.site)
	if err != nil {
		return "", err
	}
	l, err := rewind.OpenLocal(ctx, st.DB)
	if err != nil {
		return "", err
	}
	conn, err := src.Connector(st.HTTP)
	if err != nil {
		return "", scrub(err, s.site.Secret)
	}
	if err := l.SaveStore(ctx, src); err != nil {
		return "", err
	}
	c, err := l.StoreCapture(ctx, src.Name)
	if err != nil {
		return "", err
	}
	if _, err := c.Snapshot(ctx, conn, nil); err != nil {
		return src.Name, scrub(err, s.site.Secret)
	}
	return src.Name, nil
}
