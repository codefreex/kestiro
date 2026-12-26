// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/router"
)

type keepRequest struct{ got router.Request }

func (k *keepRequest) Complete(_ context.Context, r router.Request) (*router.Result, error) {
	k.got = r
	return &router.Result{Text: `{"summary":"s","edits":[{"path":"a.py","search":"a","replace":"b"}]}`}, nil
}

// TestREQ_FIX002_TheNextCandidateKnowsWhyTheLastOneFailed: a patch that
// changes the query and forgets its value fails the tests. The next answer
// can only be better when the model is told so.
func TestREQ_FIX002_TheNextCandidateKnowsWhyTheLastOneFailed(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a1B2", 9)
	cs := []*Candidate{
		{N: 1, Summary: "Use a parameter", Discarded: "the project's tests fail with this change", Diff: "-    query = a + c\n+    query = \"... ?\"\n",
			TestLog: strings.Repeat("a line of the test program\n", 200) + "token " + secret + "\nE   sqlite3.ProgrammingError: Incorrect number of bindings supplied.\n"},
		{N: 2, Discarded: "the model's patch was not usable"},
		{N: 3, Summary: "Check the name", Diff: "+    check(name)\n", TestLog: "Tests: exit 0"},
		{N: 4}, // the one that is written now
	}
	var k keepRequest
	if _, _, err := writeCandidate(context.Background(), &k, &findings.Finding{ID: "KST-1"}, "", "", budget.Scope{}, nil, 4, 4, earlier(cs), "", ""); err != nil {
		t.Fatal(err)
	}
	said := k.got.Messages[0].Content
	for _, want := range []string{"1. Use a parameter\n", "Not accepted: the project's tests fail with this change", "+    query = \"... ?\"", "Incorrect number of bindings", "2. Check the name\n"} {
		if !strings.Contains(said, want) {
			t.Errorf("%q is missing in\n%s", want, said)
		}
	}
	for _, no := range []string{secret, "3. ", "check(name)", "exit 0"} {
		if strings.Contains(said, no) {
			t.Errorf("%q should not be in\n%s", no, said)
		}
	}
	if len(said) > 6000 {
		t.Errorf("%d characters for a short patch", len(said))
	}
	if _, _, err := writeCandidate(context.Background(), &k, &findings.Finding{ID: "KST-1"}, "", "", budget.Scope{}, nil, 1, 3, nil, "", ""); err != nil || strings.Contains(k.got.Messages[0].Content, "earlier") {
		t.Errorf("the first candidate has none before it: %v %s", err, k.got.Messages[0].Content)
	}
}

// TestREQ_FIX002_AnAnswerWithoutAnEndCostsOnlyThatTry: small models now and
// then write until their time is up. The next candidate is written anyway; a
// provider that is not there still ends the fix.
func TestREQ_FIX002_AnAnswerWithoutAnEndCostsOnlyThatTry(t *testing.T) {
	failed := func(kinds ...router.ErrorKind) error {
		fe := &router.FailedError{}
		for _, k := range kinds {
			fe.Errors = append(fe.Errors, &router.Error{Kind: k, Provider: "llamacpp", Model: "small"})
		}
		return &core.ExitError{Code: core.ExitInternal, Err: fe}
	}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{failed(router.KindTimeout), true},
		{failed(router.KindCutOff, router.KindBadResponse), true},
		{failed(router.KindNetwork), false},
		{failed(router.KindTimeout, router.KindAuth), false},
		{failed(), false},
		{&core.ExitError{Code: core.ExitPartial, Err: errors.New("the budget is spent")}, false},
		{errors.New("not JSON"), false},
	} {
		if got := onlyThisAnswer(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}
