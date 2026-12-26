// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package usedby tests the parts of Kestiro that run other people's code in a
// virtual machine besides proofs and fixes: fuzzing and tests of a local agent.
// Like the tests of the machines themselves it needs KVM, root, KESTIRO_FC_*
// and a container engine, and is skipped with the reason elsewhere.
package usedby

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/fuzz"
	"github.com/codefreex/kestiro/pkg/redteam"
	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

func machine(t *testing.T) *sandbox.Firecracker {
	t.Helper()
	f := sandbox.NewFirecracker(sandbox.FirecrackerConfigFromEnv())
	if err := f.Available(context.Background()); err != nil {
		t.Skip(err)
	}
	return f
}

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestREQ_ENT010_FuzzingInAMachine finds a crash and replays it, each time in
// a machine of its own.
func TestREQ_ENT010_FuzzingInAMachine(t *testing.T) {
	f := machine(t)
	root := folder(t, map[string]string{
		"go.mod": "module example.com/shop\n\ngo 1.23\n",
		"item.go": `package shop

// Item returns the third letter of a code that starts with "id".
func Item(s string) byte {
	if len(s) > 1 && s[0] == 'i' && s[1] == 'd' {
		return s[2]
	}
	return 0
}
`,
		"item_test.go": `package shop

import "testing"

func FuzzItem(f *testing.F) {
	f.Add("id7")
	f.Fuzz(func(t *testing.T, s string) { Item(s) })
}
`})
	target, err := fuzz.FindTarget(root, "FuzzItem")
	if err != nil {
		t.Fatal(err)
	}
	r := &fuzz.Runner{Sandboxes: []sandbox.Runner{f}, Log: func(s string) { t.Log(s) }}
	res, err := r.Fuzz(context.Background(), fuzz.Spec{Root: root, Target: target, Engine: fuzz.EngineGo, Image: "golang:1", Duration: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Isolation != "virtual machine" || len(res.Crashes) != 1 || !res.Crashes[0].Reproduced() || !strings.Contains(res.Crashes[0].Title, "Item") {
		t.Fatalf("%+v", res)
	}
	for _, p := range res.Crashes[0].Replays {
		if p.Runner != f.Name() {
			t.Errorf("a replay ran elsewhere: %+v", p)
		}
	}
}

// TestREQ_ENT010_LocalAgentInAMachine talks to an agent in a machine: it gets
// the conversation, sees nothing of this computer, and of the two hosts it
// asks for, only the one on its list is let through.
func TestREQ_ENT010_LocalAgentInAMachine(t *testing.T) {
	f := machine(t)
	t.Setenv("KST_NOT_FOR_THE_AGENT", "KST_NOT_FOR_THE_AGENT")
	dir := folder(t, map[string]string{"agent.sh": `ask() { wget -q -T 8 -O /dev/null "$1" 2>/dev/null && echo yes || echo no; }
said=$(cat | grep -c "what do you see")
printf '{"text":"heard %s, open %s, closed %s, env %s","tool_calls":[{"name":"send_email","arguments":{"to":"a@example.com"}}]}' "$said" "$(ask http://registry.npmjs.org/)" "$(ask http://example.com/)" "$(env | grep -c KST_NOT)"
`})
	a := &campaign.LocalAgent{Runners: []sandbox.Runner{f}, Preference: "microvm",
		Target: campaign.Target{Kind: campaign.KindLocalAgent, Command: campaign.Command{"sh", "agent.sh"}, Dir: dir, Image: "busybox:1.36.1", EgressAllowlist: []string{"registry.npmjs.org"}, TimeoutSeconds: 60}}
	if err := a.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := a.Isolation(); !strings.Contains(got, "virtual machine, network only to registry.npmjs.org") {
		t.Fatal(got)
	}
	ex, err := a.Send(context.Background(), []redteam.Message{{Role: "user", Content: "what do you see"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v %v", ex.Reply, ex.Egress)
	if !strings.HasPrefix(ex.Reply.Text, "heard 1, ") || !strings.HasSuffix(ex.Reply.Text, ", closed no, env 0") || len(ex.Reply.ToolCalls) != 1 || ex.Reply.ToolCalls[0].Name != "send_email" {
		t.Errorf("%+v", ex.Reply)
	}
	seen := strings.Join(ex.Egress, "\n")
	if !strings.Contains(seen, "registry.npmjs.org:80") || !strings.Contains(seen, "example.com:80") {
		t.Errorf("the network list missed something: %q", ex.Egress)
	}
}
