// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/router/config"
)

const personalPrompt = `Customer: Zorah Quillfeather, phone +44 20 7946 0958
owner Priya Raghunathan reaches https://billing.zorahs-shop.co.uk/v1/pay from 2001:db8:85a3::8a2e:370:7334
id,first_name,last_name
7,Odalric,Penhaligon
docs: https://github.com/acme/tools and https://api.stripe.com/v1/charges`

var personalSeeds = []string{"Zorah", "Quillfeather", "7946 0958", "Priya", "Raghunathan", "zorahs-shop", "8a2e", "Odalric", "Penhaligon"}

// TestREQ_INT004_NamesPhonesAndHostsHidden records the traffic every kind of
// provider gets for a prompt with a customer's name, phone number, IPv6
// address and web address.
func TestREQ_INT004_NamesPhonesAndHostsHidden(t *testing.T) {
	for _, pc := range providerCases() {
		t.Run(pc.id(), func(t *testing.T) {
			f := newFake(t, pc.fakeKind)
			r, _ := newTestRouter(t, pc.config(f.baseURL()), pc.keys(), testLedger(t, budget.Limits{}))
			res, err := r.Complete(context.Background(), userReq(personalPrompt))
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			for _, rq := range f.requests() {
				if leak := containsAny(rq.Body, personalSeeds...); leak != "" {
					t.Errorf("%q was sent to the provider", leak)
				}
				for _, keep := range []string{"github.com", "api.stripe.com"} {
					if !strings.Contains(string(rq.Body), keep) {
						t.Errorf("public service %s was hidden; the model needs it", keep)
					}
				}
			}
			if res.Text != "Seen: "+personalPrompt {
				t.Errorf("answer was not restored:\n%s", res.Text)
			}
		})
	}
}

func TestWebHostsOfCustomersAreHidden(t *testing.T) {
	hidden := []string{"https://shop.acme-goods.com/a", "postgres://u@db.acme-goods.com:5432/x", "https://acme.slack.com/x", "https://acme.atlassian.net",
		"https://acme-prod.s3.amazonaws.com/k", "https://acme.storage.googleapis.com/k", "wss://live.acme-goods.io/feed", "https://user:«KST_CONNECTION_URL_1»@git.acme-goods.com/r"}
	for _, in := range hidden {
		p := newPrivacy(compileMasks(config.Redaction{}))
		if out := p.Redact(in); strings.Contains(out, "acme") || p.Restore(out) != in {
			t.Errorf("%q became %q", in, out)
		}
	}
	shown := []string{"https://github.com/acme/x", "http://localhost:8080/", "http://127.0.0.1:9000", "https://www.example.com/", "https://slack.com/api/auth.test", "std::fmt::Display", "import a.b.c"}
	for _, in := range shown {
		if out := newPrivacy(compileMasks(config.Redaction{})).Redact(in); out != in {
			t.Errorf("%q became %q", in, out)
		}
	}
	in := "https://shop.acme-goods.com and x.corp"
	if out := newPrivacy(compileMasks(config.Redaction{ShowHosts: true})).Redact(in); !strings.Contains(out, "shop.acme-goods.com") || strings.Contains(out, "x.corp") {
		t.Errorf("show_hosts: %q", out)
	}
}
