// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/rewind/storeproxy"
)

func newRcvStoreProxyCmd(app *App) *cobra.Command {
	var listen, agent, team, env, cert, key string
	var tokens, hold, unrecorded bool
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "proxy <name> --agent <name>",
		Short: "Check and record what an agent does through the store's API",
		Long: `Serves the store's own API on an address of this machine. Point the agent's store settings at it: the
WooCommerce REST API (/wp-json/wc/v3/) or Shopify's Admin API (/admin/api/, REST and GraphQL).

Every request is checked by Guard like any other action of the agent. Policies can name them
<store>.orders.update, <store>.products.delete, <store>.refunds.create and so on, and limit the amount of
a refund. What a request changed is recorded for the agent's session, so kestiro recover store preview and
apply can take back exactly those changes and keep everyone else's.

Changes of the store itself, for example its payment methods, taxes, shipping or discounts, cannot be undone.
They wait for a person's approval once a signed policy is in force; before that they are only noted.

By default the agent keeps using its own store API key. With --hold-key it never sees one: it signs in with
an access token (kestiro guard tokens create) in the place of the key, and Kestiro adds the saved key.

Requests whose changes cannot be recorded, for example Shopify bulk operations, are refused unless you
give --allow-unrecorded. So are changes to the store's webhooks and access tokens, which let others read
the store past Kestiro.`,
		Example: `  kestiro recover store proxy shop --agent price-bot
  kestiro recover store proxy shop --hold-key --listen 0.0.0.0:7443 --tls-cert shop.pem --tls-key shop.key`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tokens = tokens || hold
			var ident gateway.Identity
			var err error
			if agent != "" || !tokens {
				if ident, err = grgIdentity(agent, team, env, "store"); err != nil {
					return err
				}
			}
			clientTLS, err := grgTLS(cert, key)
			if err != nil {
				return err
			}
			if !gateway.IsLoopback(listen) && clientTLS == nil {
				return core.Usage("%s accepts connections from other machines; give --tls-cert and --tls-key so keys are not sent in the clear", listen)
			}
			ctx := cmd.Context()
			c, conn, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			lctx, stop := context.WithCancel(ctx)
			defer stop()
			logf := grgLogger(app.Err)
			rt, gw, err := grgOpen(ctx, lctx, app, wait, logf)
			if err != nil {
				return err
			}
			defer gw.EndSessions(context.Background())
			o := storeproxy.Options{Capture: c, Store: conn, Backend: gw.Derive(storeproxy.Layer), Identity: ident, Hold: hold, AllowUnrecorded: unrecorded, Logf: logf}
			if tokens {
				o.Auth = &gateway.StoreAuth{Tokens: gateway.NewTokenStore(rt.DB), Logf: logf}
			}
			if err := startRecoveryUpkeep(lctx, rt.DB, logf); err != nil {
				return err
			}
			px, err := storeproxy.New(o)
			if err != nil {
				return core.Usage("%v", err)
			}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", listen, err)
			}
			scheme := "http"
			if clientTLS != nil {
				ln, scheme = tls.NewListener(ln, clientTLS), "https"
			}
			address := scheme + "://" + ln.Addr().String()
			_ = app.Print(map[string]any{"listen": address, "store": c.Src.Name, "agent": ident.Agent}, func(w io.Writer) {
				who := ident.Agent
				if who == "" {
					who = "the agent each access token names"
				}
				fmt.Fprintf(w, "Checking and recording what %s does with %s (press Ctrl+C to stop)\n", who, c.Src.Name)
				fmt.Fprintf(w, "  Store address for the agent: %s\n", address)
				switch {
				case hold && c.Src.Kind == rewind.StoreShopify:
					fmt.Fprintln(w, "  Admin API access token for the agent: an access token from kestiro guard tokens create")
				case hold:
					fmt.Fprintln(w, "  Consumer key and secret for the agent: any key, and an access token from kestiro guard tokens create as the secret")
				default:
					fmt.Fprintln(w, "  The agent keeps using its own store API key.")
				}
			})
			return px.Serve(ctx, ln)
		},
	}
	f := cmd.Flags()
	f.StringVar(&agent, "agent", "", "the agent that uses this address")
	f.StringVar(&team, "team", "", "the agent's team")
	f.StringVar(&env, "env", "", "where the agent runs: lab, staging or production")
	f.StringVar(&listen, "listen", "127.0.0.1:7412", "address the agent connects to")
	f.BoolVar(&tokens, "tokens", false, "let requests name their agent with an access token in the "+gateway.HeaderAgentToken+" header")
	f.BoolVar(&hold, "hold-key", false, "keep the store's key from the agent; it signs in with an access token")
	f.BoolVar(&unrecorded, "allow-unrecorded", false, "pass on requests whose changes Kestiro cannot record")
	f.StringVar(&cert, "tls-cert", "", "certificate for this address (needed for addresses other than this machine)")
	f.StringVar(&key, "tls-key", "", "key for --tls-cert")
	f.DurationVar(&wait, "approval-wait", gateway.DefaultApprovalWait, "how long a held request waits for approval before the agent is told to retry")
	return cmd
}

// grgStoreProxy serves a saved store to one run of an agent. The agent gets
// a key that works only here and only during the run.
func grgStoreProxy(ctx context.Context, app *App, name string, gw *gateway.Gateway, ident gateway.Identity, logf func(string, ...any)) ([]string, error) {
	c, conn, _, err := rcvStoreOpen(ctx, app, name)
	if err != nil {
		return nil, err
	}
	pass := storeproxy.Key{Key: "ck_" + grgRandom(), Secret: "cs_" + grgRandom()}
	if c.Src.Kind == rewind.StoreShopify {
		pass = storeproxy.Key{Secret: "shpat_" + grgRandom()}
	}
	px, err := storeproxy.New(storeproxy.Options{Capture: c, Store: conn, Backend: gw.Derive(storeproxy.Layer), Identity: ident, Hold: true, Pass: pass, Logf: logf})
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start the store proxy: %w", err)
	}
	go func() {
		if err := px.Serve(ctx, ln); err != nil && ctx.Err() == nil {
			logf("store %s: %v", name, err)
		}
	}()
	out := []string{"KESTIRO_STORE_PROXY=" + ln.Addr().String(), "KESTIRO_STORE_URL=http://" + ln.Addr().String()}
	if c.Src.Kind == rewind.StoreShopify {
		return append(out, rcvEnvStoreToken+"="+pass.Secret), nil
	}
	return append(out, rcvEnvStoreKey+"="+pass.Key, rcvEnvStoreSecret+"="+pass.Secret), nil
}

func grgRandom() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// grgStoreNote tells a person what the agent's program must read.
func grgStoreNote(name string, env []string) string {
	keys := make([]string, 0, len(env))
	for _, e := range env[1:] {
		k, _, _ := strings.Cut(e, "=")
		keys = append(keys, k)
	}
	return fmt.Sprintf("%s: the store's address and a key for this run are in %s.", name, strings.Join(keys, ", "))
}
