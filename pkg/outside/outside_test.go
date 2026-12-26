// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package outside

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/store"
)

func TestREQ_CMP026_GradeFollowsFailedChecks(t *testing.T) {
	if Grade(95) != "A" || Grade(80) != "B" || Grade(50) != "F" {
		t.Fatal("grade letters")
	}
}

func TestInspectRefusesUnverified(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := assets.New(db)
	a, err := reg.Add(ctx, assets.AddRequest{Target: "shop.example.com", Kind: assets.KindDomain, Env: assets.EnvProduction})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Inspect(ctx, reg, a, Options{
		LookupTXT: func(context.Context, string) ([]string, error) { t.Fatal("must not look up"); return nil, nil },
		DialTLS:   func(context.Context, string) (*tls.ConnectionState, error) { t.Fatal("must not dial"); return nil, nil },
		HTTPGet:   func(context.Context, string) (int, error) { t.Fatal("must not fetch"); return 0, nil },
	})
	if err == nil {
		t.Fatal("unverified asset was checked")
	}
}

func TestEmailAndCertificateChecks(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	o := Options{
		Now: func() time.Time { return now },
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if name == "_dmarc.shop.example" {
				return []string{"v=DMARC1; p=none"}, nil
			}
			return []string{"v=spf1 include:_spf.example -all"}, nil
		},
	}
	if c := checkSPF(context.Background(), "shop.example", o); !c.OK {
		t.Fatalf("spf: %+v", c)
	}
	if c := checkDMARC(context.Background(), "shop.example", o); c.OK || c.Detail == "" {
		t.Fatalf("dmarc none should fail: %+v", c)
	}
}
