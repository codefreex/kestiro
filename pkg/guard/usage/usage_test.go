// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package usage

import (
	"math"
	"testing"

	"github.com/codefreex/kestiro/pkg/router/config"
)

func TestREQ_GRD006_ReadsWhatModelsUsed(t *testing.T) {
	for name, c := range map[string]struct {
		body    string
		in, out int64
		model   string
	}{
		"openai":           {`{"model":"gpt-x","usage":{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":40}}}`, 100, 20, "gpt-x"},
		"openai responses": {`{"model":"gpt-x","usage":{"input_tokens":100,"output_tokens":20,"input_tokens_details":{"cached_tokens":40}}}`, 100, 20, "gpt-x"},
		"anthropic":        {`{"model":"claude-x","usage":{"input_tokens":10,"output_tokens":20,"cache_read_input_tokens":70,"cache_creation_input_tokens":5}}`, 85, 20, "claude-x"},
		"anthropic stream": {"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-x\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
			"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":33}}\n", 10, 33, "claude-x"},
		"openai stream": {"data: {\"model\":\"gpt-x\",\"usage\":null}\n\ndata: {\"model\":\"gpt-x\",\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\ndata: [DONE]\n", 7, 3, "gpt-x"},
		"google":        {`{"modelVersion":"gemini-x","usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":4,"thoughtsTokenCount":2}}`, 9, 6, "gemini-x"},
		"google stream": {`[{"modelVersion":"gemini-x","usageMetadata":{"promptTokenCount":9}},{"modelVersion":"gemini-x","usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":4}}]`, 9, 4, "gemini-x"},
		"bedrock":       {`{"output":{},"stopReason":"end_turn","usage":{"inputTokens":30,"outputTokens":8,"totalTokens":38}}`, 30, 8, "amazon bedrock"},
	} {
		got, ok := FromAnswer([]byte(c.body))
		if !ok || got.In != c.in || got.Out != c.out || got.Model != c.model {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
	for _, body := range []string{``, `{}`, `{"usage":{"prompt_tokens":5,"completion_tokens":5}}`, `{"model":"car","usage":"daily"}`,
		`{"model":"x","usage":{"prompt_tokens":99999999999,"completion_tokens":1}}`, `{"usage":{"inputTokens":30}}`, `the "usage of models`} {
		if got, ok := FromAnswer([]byte(body)); ok {
			t.Errorf("%s: %+v", body, got)
		}
	}
}

func TestREQ_GRD006_Prices(t *testing.T) {
	cfg := config.Defaults()
	cfg.Prices = map[string]config.Price{"anthropic:claude-x": {InputPerMTok: 10, OutputPerMTok: 50}}
	m := NewMeter(cfg)
	u, ok := m.Measure(nil, []byte(`{"model":"claude-x","usage":{"input_tokens":1000,"output_tokens":100,"cache_read_input_tokens":1000}}`))
	if !ok || u.Guessed || u.Tokens != 2100 || math.Abs(u.CostUSD-(0.01+0.001+0.005)) > 1e-9 {
		t.Fatalf("got %+v", u)
	}
	u, ok = NewMeter(nil).Measure(nil, []byte(`{"model":"nobody-knows","usage":{"prompt_tokens":1000,"completion_tokens":100}}`))
	if !ok || !u.Guessed || u.CostUSD <= 0 {
		t.Fatalf("got %+v", u)
	}
	if u, _ = NewMeter(nil).Measure(nil, []byte(`{"model":"x","usage":{"prompt_tokens":1,"completion_tokens":1,"cost":0.5}}`)); u.CostUSD != 0.5 || u.Guessed {
		t.Fatalf("got %+v", u)
	}
}
