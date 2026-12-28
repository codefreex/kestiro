// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

// Package usage reads what AI models really used from the answers of model
// providers that pass through Guard. Guard's token and spending limits count
// these numbers instead of what a caller says about itself. What a coding
// agent uses does not pass through Guard and is not counted.
package usage

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// maxTokens is more than any model takes in one call. A larger number is
// not a usage record.
const maxTokens = 50_000_000

// Tokens are the token counts of one or more model calls.
type Tokens struct {
	Model string
	// In includes tokens written to and read from the provider's cache.
	In, Out int64
	// CacheRead and CacheWrite are parts of In that providers price
	// differently.
	CacheRead, CacheWrite int64
	// CostUSD is the cost when the provider itself reports one.
	CostUSD float64
}

// Total is all tokens together.
func (t Tokens) Total() int64 { return t.In + t.Out }

func (t Tokens) ok() bool {
	return t.In >= 0 && t.Out >= 0 && t.Total() > 0 && t.Total() <= maxTokens
}

// block is a usage object in the shapes OpenAI, Anthropic, Google, Mistral,
// OpenRouter and those compatible with them use.
type block struct {
	InputTokens   *int64 `json:"input_tokens"`
	OutputTokens  *int64 `json:"output_tokens"`
	CacheCreation int64  `json:"cache_creation_input_tokens"`
	CacheRead     int64  `json:"cache_read_input_tokens"`
	Prompt        *int64 `json:"prompt_tokens"`
	Completion    *int64 `json:"completion_tokens"`
	PromptDetails struct {
		Cached int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputDetails struct {
		Cached int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	Cost         float64 `json:"cost"`
	TotalCostUSD float64 `json:"total_cost_usd"`
	// Google.
	GPrompt    *int64 `json:"promptTokenCount"`
	GOut       int64  `json:"candidatesTokenCount"`
	GThoughts  int64  `json:"thoughtsTokenCount"`
	GToolInput int64  `json:"toolUsePromptTokenCount"`
	GCached    int64  `json:"cachedContentTokenCount"`
	// Amazon Bedrock.
	BIn  *int64 `json:"inputTokens"`
	BOut int64  `json:"outputTokens"`
}

func (b block) tokens(model string) Tokens {
	t := Tokens{Model: model, CostUSD: max(b.Cost, b.TotalCostUSD)}
	deref := func(p *int64) int64 {
		if p == nil {
			return 0
		}
		return *p
	}
	switch {
	case b.Prompt != nil || b.Completion != nil:
		t.In, t.Out, t.CacheRead = deref(b.Prompt), deref(b.Completion), b.PromptDetails.Cached
	case b.GPrompt != nil:
		t.In, t.Out, t.CacheRead = *b.GPrompt+b.GToolInput, b.GOut+b.GThoughts, b.GCached
	case b.BIn != nil:
		t.In, t.Out = *b.BIn, b.BOut
	case b.InputTokens != nil || b.OutputTokens != nil:
		t.In, t.Out = deref(b.InputTokens), deref(b.OutputTokens)
		if b.CacheCreation > 0 || b.CacheRead > 0 {
			// Anthropic counts cached tokens beside input_tokens.
			t.CacheRead, t.CacheWrite = b.CacheRead, b.CacheCreation
			t.In += b.CacheRead + b.CacheCreation
		} else {
			t.CacheRead = b.InputDetails.Cached // OpenAI counts them inside
		}
	}
	return t
}

type answer struct {
	Model        string `json:"model"`
	ModelVersion string `json:"modelVersion"`
	Usage        *block `json:"usage"`
	UsageMeta    *block `json:"usageMetadata"`
	StopReason   string `json:"stopReason"` // Amazon Bedrock, which does not name the model
	// Streams nest the first part of the answer.
	Message *struct {
		Model string `json:"model"`
		Usage *block `json:"usage"`
	} `json:"message"`
	Response *struct {
		Model string `json:"model"`
		Usage *block `json:"usage"`
	} `json:"response"`
}

func (a answer) read(t *Tokens) {
	for _, m := range []string{a.Model, a.ModelVersion} {
		if m != "" {
			t.Model = m
		}
	}
	merge := func(b *block) {
		if b == nil {
			return
		}
		// Streams report running totals; the last and largest is right.
		n := b.tokens("")
		t.In, t.Out = max(t.In, n.In), max(t.Out, n.Out)
		t.CacheRead, t.CacheWrite = max(t.CacheRead, n.CacheRead), max(t.CacheWrite, n.CacheWrite)
		t.CostUSD = max(t.CostUSD, n.CostUSD)
	}
	if a.Message != nil {
		if a.Message.Model != "" {
			t.Model = a.Message.Model
		}
		merge(a.Message.Usage)
	}
	if a.Response != nil {
		if a.Response.Model != "" {
			t.Model = a.Response.Model
		}
		merge(a.Response.Usage)
	}
	merge(a.Usage)
	merge(a.UsageMeta)
	if t.Model == "" && a.StopReason != "" && a.Usage != nil && a.Usage.BIn != nil {
		t.Model = "amazon bedrock"
	}
}

// FromAnswer reads the usage a model provider reports in its answer, plain
// or streamed. ok is false when the answer is not from a model.
func FromAnswer(body []byte) (Tokens, bool) {
	var t Tokens
	b := bytes.TrimSpace(body)
	if len(b) == 0 || !(bytes.Contains(b, []byte(`"usage`)) || bytes.Contains(b, []byte(`"usageMetadata"`))) {
		return t, false
	}
	if b[0] == '{' {
		var a answer
		if json.Unmarshal(b, &a) != nil {
			return t, false
		}
		a.read(&t)
		return t, t.Model != "" && t.ok()
	}
	if b[0] == '[' { // Google streams a JSON array
		var as []answer
		if json.Unmarshal(b, &as) != nil {
			return t, false
		}
		for _, a := range as {
			a.read(&t)
		}
		return t, t.Model != "" && t.ok()
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		line, ok := bytes.CutPrefix(sc.Bytes(), []byte("data:"))
		if !ok {
			continue
		}
		var a answer
		if json.Unmarshal(bytes.TrimSpace(line), &a) == nil {
			a.read(&t)
		}
	}
	return t, t.Model != "" && t.ok()
}

// Meter prices usage.
type Meter struct{ prices router.Prices }

// NewMeter uses the prices of the Kestiro configuration.
func NewMeter(cfg *config.Config) *Meter {
	if cfg == nil {
		cfg = config.Defaults()
	}
	return &Meter{prices: router.NewPrices(cfg)}
}

// provider guesses who serves a model, for the price table.
func provider(model string) (name, id string) {
	id = strings.TrimPrefix(model, "models/")
	if p, rest, ok := strings.Cut(id, "/"); ok { // anthropic/claude-..., openai/gpt-...
		return p, rest
	}
	for _, m := range []struct{ prefix, name string }{{"claude", "anthropic"}, {"gpt", "openai"}, {"o1", "openai"}, {"o3", "openai"},
		{"o4", "openai"}, {"codex", "openai"}, {"gemini", "google"}, {"mistral", "mistral"}, {"deepseek", "deepseek"}, {"grok", "xai"}} {
		if strings.HasPrefix(id, m.prefix) {
			return m.name, id
		}
	}
	return "", id
}

// Cost is what the tokens cost. known is false when no price is set for the
// model: the cost is then a deliberately high guess.
func (m *Meter) Cost(t Tokens) (usd float64, known bool) {
	if t.CostUSD > 0 {
		return t.CostUSD, true
	}
	name, id := provider(t.Model)
	pr := m.prices.Lookup(router.Spec{Name: name}, id)
	// Reading the cache costs a tenth and writing it a quarter more than
	// other input with the providers that report it.
	in := float64(t.In-t.CacheRead-t.CacheWrite) + 0.1*float64(t.CacheRead) + 1.25*float64(t.CacheWrite)
	return in/1e6*pr.InputPerMTok + float64(t.Out)/1e6*pr.OutputPerMTok, pr.Known
}

// Measure is an engine.Pipeline.Measure: it reads the usage in a result.
func (m *Meter) Measure(_ *engine.Call, result []byte) (engine.Usage, bool) {
	t, ok := FromAnswer(result)
	if !ok {
		return engine.Usage{}, false
	}
	usd, known := m.Cost(t)
	return engine.Usage{Model: t.Model, Tokens: t.Total(), CostUSD: usd, Guessed: !known}, true
}
