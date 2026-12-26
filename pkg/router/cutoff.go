// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import "strings"

const (
	leastRoom = 8000
	mostRoom  = 32000
)

// cutOff reports an answer that the answer limit stopped before it was
// usable: a thinking model that never got to its answer, or JSON that ends
// half way. Plain text that is cut short is still worth having.
func cutOff(resp *ModelResponse, wantsJSON bool) bool {
	switch strings.ToLower(resp.StopReason) {
	case "length", "max_tokens", "max_output_tokens": // chat, Anthropic and Gemini, OpenAI responses
		return wantsJSON || strings.TrimSpace(resp.Text) == ""
	}
	return false
}

// roomier is the answer limit for the second try.
func roomier(limit int) int {
	return max(limit, min(max(4*limit, leastRoom), mostRoom))
}

func (u *Usage) add(v Usage) {
	u.InputTokens += v.InputTokens
	u.OutputTokens += v.OutputTokens
	u.Estimated = u.Estimated || v.Estimated
}
