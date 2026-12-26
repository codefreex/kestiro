// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package threatmodel

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/router"
)

var corpus = fstest.MapFS{
	"api/server.js":                   {Data: []byte("const { Pool } = require('pg');\nconst redis = require('redis');\nconst stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);\napp.get('/api/orders/:id', requireAuth, getOrder);\napp.post('/api/checkout', checkout);\nrouter.delete('/admin/users/:id', isAuthenticated, del);\napp.post('/webhooks/stripe', express.raw(), hook);\n")},
	"svc/app.py":                      {Data: []byte("import boto3\ns3 = boto3.client('s3')\n@app.route('/upload', methods=['POST'])\ndef upload():\n    f = request.files['f']\n@router.get('/items/{item_id}')\ndef item(item_id: int):\n    pass\n")},
	"go/main.go":                      {Data: []byte("package main\n\nimport _ \"github.com/lib/pq\"\n\nfunc main() {\n\thttp.HandleFunc(\"GET /health\", h)\n\tr.POST(\"/v1/payments\", pay)\n}\n")},
	"web/app/api/users/[id]/route.ts": {Data: []byte("export async function GET(req) {}\nexport async function PATCH(req) {}\n")},
	"web/routes.rb":                   {Data: []byte("resources :invoices\nget '/status', to: 'status#show'\n")},
	"ai/agent.py":                     {Data: []byte("from openai import OpenAI\nc = OpenAI()\nc.chat.completions.create(model='gpt-4o', messages=[])\n")},
	"node_modules/x/index.js":         {Data: []byte("app.get('/should-not-appear', h)\n")},
	".github/workflows/ci.yml":        {Data: []byte("on: push\n")},
}

var wantRoutes = []string{"/api/orders/:id", "/api/checkout", "/admin/users/:id", "/webhooks/stripe", "/upload", "/items/{item_id}", "/health", "/v1/payments", "/api/users/[id]", "invoices", "/status"}
var wantStores = []string{"PostgreSQL", "Redis", "Amazon S3"}

// TestREQ_DET032_DraftListsEveryRouteAndDataStore maps a mixed repository and
// checks the outline lists every route and data store and follows STRIDE.
func TestREQ_DET032_DraftListsEveryRouteAndDataStore(t *testing.T) {
	m, err := Build(context.Background(), corpus, "shop")
	if err != nil {
		t.Fatal(err)
	}
	text := Outline(m, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	for _, r := range wantRoutes {
		if !strings.Contains(text, "`"+r+"`") {
			t.Errorf("route %s missing", r)
		}
	}
	if strings.Contains(text, "should-not-appear") {
		t.Error("dependency code was mapped")
	}
	for _, s := range wantStores {
		if !strings.Contains(text, s) {
			t.Errorf("data store %s missing", s)
		}
	}
	for _, sec := range []string{"## 2. Assets", "## 3. Entry points", "## 4. Trust boundaries", "| Spoofing |", "| Tampering |", "| Repudiation |", "| Information disclosure |", "| Denial of service |", "| Elevation of privilege |", "## 6. Abuse cases", "forged webhook", "File uploads", "prompt injection"} {
		if !strings.Contains(text, sec) {
			t.Errorf("outline lacks %q", sec)
		}
	}
	auth := map[string]bool{}
	for _, r := range m.Routes {
		auth[r.Path] = r.AuthSeen
	}
	if !auth["/api/orders/:id"] || auth["/api/checkout"] {
		t.Errorf("auth hints wrong: %v", auth)
	}
	if len(m.SecretsEnv) != 1 || m.SecretsEnv[0] != "STRIPE_SECRET_KEY" {
		t.Errorf("secret settings = %v", m.SecretsEnv)
	}
}

type fakeDrafter struct{ req router.Request }

func (f *fakeDrafter) Complete(_ context.Context, req router.Request) (*router.Result, error) {
	f.req = req
	return &router.Result{Text: "```markdown\n# Threat model draft: shop\n\n## 1. What the system is\nA shop.\n```", Provider: "fake", Model: "m", CostUSD: 0.01}, nil
}

func (f *fakeDrafter) Plan(context.Context, router.Request, int) (*budget.CostPlan, error) {
	return &budget.CostPlan{}, nil
}

// TestREQ_DET032_ModelDraftKeepsInventory: a model-written draft still
// lists every route and data store found in the code.
func TestREQ_DET032_ModelDraftKeepsInventory(t *testing.T) {
	m, _ := Build(context.Background(), corpus, "shop")
	f := &fakeDrafter{}
	text, res, err := ModelDraft(context.Background(), f, m, "", budget.Scope{JobID: "job_1"}, "Runs on Fly.io", time.Now())
	if err != nil || res.CostUSD != 0.01 {
		t.Fatal(err)
	}
	if f.req.Task != "threat-model" || !strings.Contains(f.req.Messages[0].Content, "Runs on Fly.io") || !strings.Contains(f.req.Messages[0].Content, "/api/checkout") {
		t.Fatalf("request = %+v", f.req)
	}
	if strings.Contains(text, "```") || !strings.HasPrefix(text, "# Threat model draft: shop") {
		t.Fatalf("draft not cleaned: %q", text[:60])
	}
	for _, r := range wantRoutes {
		if !strings.Contains(text, "`"+r+"`") {
			t.Errorf("route %s missing from model draft", r)
		}
	}
	for _, s := range wantStores {
		if !strings.Contains(text, s) {
			t.Errorf("store %s missing from model draft", s)
		}
	}
}
