// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/store"
)

// modelRouter builds the same router the CLI uses: kestiro AI credits as a
// provider, Cloud routes, and the live Cloud address of the signed-in org.
func (s *Server) modelRouter(ctx context.Context, cfg *config.Config, ks *keys.Store, ledger *budget.Ledger) (*router.Router, error) {
	refreshAPIKestiroURL(s.o.Home, cfg)
	keySrc, routes := apiKestiroRuntime(ctx, s, cfg, ks)
	return router.New(router.Options{Config: cfg, Keys: keySrc, CloudRoutes: routes, Ledger: ledger})
}

func refreshAPIKestiroURL(home string, cfg *config.Config) {
	if cfg == nil {
		return
	}
	p, ok := cfg.Providers[router.KestiroProvider]
	if !ok {
		return
	}
	if home == "" {
		var err error
		home, err = store.Home()
		if err != nil {
			return
		}
	}
	prof, err := cloudclient.LoadProfile(home)
	if err != nil || prof.OrgID == "" {
		return
	}
	p.BaseURL = router.CloudBaseURL(cloudclient.ServerFor("", prof, nil), prof.OrgID)
	cfg.Providers[router.KestiroProvider] = p
}

func apiKestiroRuntime(ctx context.Context, s *Server, cfg *config.Config, ks *keys.Store) (router.KeySource, *router.CloudRoutes) {
	if _, ok := cfg.Providers[router.KestiroProvider]; !ok {
		return ks, nil
	}
	tok := apiCloudToken(ctx, s, ks)
	src := router.CloudKeys{Base: ks, Token: tok}
	if cfg.Model.Routing != router.RoutingKestiro {
		return src, nil
	}
	home := s.o.Home
	if home == "" {
		var err error
		home, err = store.Home()
		if err != nil {
			return src, nil
		}
	}
	cachePath := router.RoutesCacheFile(home)
	cached := router.LoadCloudRoutes(cachePath)
	if cached != nil && time.Since(cached.FetchedAt) < 10*time.Minute {
		return src, cached
	}
	p, err := cloudclient.LoadProfile(home)
	if err != nil {
		return src, cached
	}
	token, err := tok()
	if err != nil || token == "" {
		return src, cached
	}
	fctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := cloudclient.New(cloudclient.ServerFor("", p, nil))
	if err != nil {
		return src, cached
	}
	c.Token = token
	org, err := c.Organization(fctx, p, nil)
	if err != nil {
		return src, cached
	}
	fresh, err := router.FetchCloudRoutes(fctx, nil, cloudclient.ServerFor("", p, nil), org, token)
	if err != nil {
		return src, cached
	}
	_ = router.SaveCloudRoutes(cachePath, fresh)
	return src, fresh
}

func apiCloudToken(ctx context.Context, s *Server, ks *keys.Store) func() (string, error) {
	return func() (string, error) {
		if tok := strings.TrimSpace(os.Getenv(cloudclient.EnvToken)); tok != "" {
			return tok, nil
		}
		if ks == nil {
			return "", cloudclient.ErrNotSignedIn
		}
		return cloudclient.KeyStore(ks).Get(cloudclient.SecretSession)
	}
}
