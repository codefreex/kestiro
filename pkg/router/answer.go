// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import "encoding/json"

// answerFormat asks a model server on your own computers to write only JSON of
// the given shape. Small models often forget a comma or a quotation mark, and
// a whole answer is lost with it; these servers can rule that out word by
// word. The large cloud models do without, and other servers may refuse a
// setting they do not know, so it goes only to those that are known to have it.
func answerFormat(provider string, shape json.RawMessage) map[string]any {
	if len(shape) == 0 {
		return nil
	}
	switch provider {
	case "llamacpp", "ollama", "vllm":
		return map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "answer", "strict": true, "schema": shape}}
	}
	return nil
}
