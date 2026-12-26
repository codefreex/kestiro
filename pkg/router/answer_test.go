// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestREQ_ENT013_LocalModelsAreHeldToTheAnswer: the servers people run
// themselves get the shape of the answer, others never see the setting.
func TestREQ_ENT013_LocalModelsAreHeldToTheAnswer(t *testing.T) {
	shape := json.RawMessage(`{"type":"object","required":["b","a"],"properties":{"b":{"type":"string"},"a":{"type":"string"}}}`)
	for name, want := range map[string]bool{"llamacpp": true, "ollama": true, "vllm": true, "openai": false, "corp": false, "openrouter": false} {
		var body struct {
			Format *struct {
				Type   string `json:"type"`
				Schema struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"json_schema"`
			} `json:"response_format"`
		}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &body)
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{}"}}]}`)
		}))
		o := &openAIChat{httpBase: httpBase{name: name, baseURL: s.URL, hc: s.Client()}, maxField: "max_tokens"}
		_, err := o.Complete(context.Background(), "", ModelRequest{Model: "m", Answer: shape, Messages: []Message{{Role: RoleUser, Content: "hi"}}})
		s.Close()
		if err != nil {
			t.Fatal(err)
		}
		if (body.Format != nil) != want {
			t.Errorf("%s: response_format sent: %v, want %v", name, body.Format != nil, want)
		}
		// Models write the parts in the order of the schema.
		if want && (body.Format.Type != "json_schema" || string(body.Format.Schema.Schema) != string(shape)) {
			t.Errorf("%s: %+v", name, body.Format)
		}
	}
}
