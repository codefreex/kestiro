// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/redact"
)

// JSON-RPC 2.0 framing as MCP uses it.

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (m *rpcMessage) isRequest() bool      { return m.Method != "" && len(m.ID) > 0 }
func (m *rpcMessage) isNotification() bool { return m.Method != "" && len(m.ID) == 0 }
func (m *rpcMessage) isResponse() bool     { return m.Method == "" && len(m.ID) > 0 }

// JSON-RPC error codes used by the gateway.
const (
	codeInvalidParams = -32602
	codeInternal      = -32603
	// codeStopped is returned for requests refused by the kill switch.
	codeStopped = -32001
)

func parseMessage(b []byte) (*rpcMessage, error) {
	var m rpcMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func encode(m *rpcMessage) []byte {
	m.JSONRPC = "2.0"
	b, _ := json.Marshal(m)
	return b
}

func errorResponse(id json.RawMessage, code int, msg string, data any) []byte {
	e := &rpcError{Code: code, Message: msg}
	if data != nil {
		e.Data, _ = json.Marshal(data)
	}
	return encode(&rpcMessage{ID: id, Error: e})
}

func resultResponse(id json.RawMessage, result json.RawMessage) []byte {
	return encode(&rpcMessage{ID: id, Result: result})
}

// isBatch reports whether a JSON text is an array (a JSON-RPC batch).
func isBatch(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && t[0] == '['
}

// ---------------------------------------------------------------------------
// MCP messages

type toolCallParams struct {
	Name      string                     `json:"name"`
	Arguments json.RawMessage            `json:"arguments,omitempty"`
	Meta      map[string]json.RawMessage `json:"_meta,omitempty"`
}

// metaApprovalKey lets programmatic MCP clients pass an approval ticket.
const metaApprovalKey = "kestiro/approval_id"

func (p toolCallParams) approvalID() string {
	var s string
	if raw, ok := p.Meta[metaApprovalKey]; ok {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

// decodeArgs reads tool arguments, keeping numbers exact.
func decodeArgs(raw json.RawMessage) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("tool arguments must be a JSON object")
	}
	return m, nil
}

// toolsPage is one tools/list result, split into the tools and the rest.
type toolsPage struct {
	fields     map[string]json.RawMessage
	tools      []json.RawMessage
	defs       []pins.ToolDef
	nextCursor string
	// checked marks the tools that could be read into defs, and so were
	// checked. A tool Kestiro could not read (a description that is not
	// text, annotations that are not an object) is never passed on.
	checked []bool
}

func parseToolsPage(result json.RawMessage) (*toolsPage, error) {
	p := &toolsPage{}
	if err := json.Unmarshal(result, &p.fields); err != nil {
		return nil, fmt.Errorf("read tools/list result: %w", err)
	}
	if raw, ok := p.fields["tools"]; ok {
		if err := json.Unmarshal(raw, &p.tools); err != nil {
			return nil, fmt.Errorf("read tools/list result: %w", err)
		}
	}
	if raw, ok := p.fields["nextCursor"]; ok {
		_ = json.Unmarshal(raw, &p.nextCursor)
	}
	p.checked = make([]bool, len(p.tools))
	for i, t := range p.tools {
		var d pins.ToolDef
		if json.Unmarshal(t, &d) == nil && strings.TrimSpace(d.Name) != "" {
			p.defs = append(p.defs, d)
			p.checked[i] = true
		}
	}
	return p, nil
}

// filtered returns the result without the hidden tools and without the
// tools that could not be read (and so were not checked).
func (p *toolsPage) filtered(rep ToolsReport) json.RawMessage {
	keep := make([]json.RawMessage, 0, len(p.tools))
	for i, t := range p.tools {
		if i >= len(p.checked) || !p.checked[i] {
			continue
		}
		var d struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(t, &d)
		if rep.Hidden(d.Name) {
			continue
		}
		keep = append(keep, t)
	}
	fields := make(map[string]json.RawMessage, len(p.fields))
	for k, v := range p.fields {
		fields[k] = v
	}
	fields["tools"], _ = json.Marshal(keep)
	b, _ := json.Marshal(fields)
	return b
}

// toolResult builds an MCP CallToolResult with one text block.
func toolResult(text string, isError bool, meta map[string]any) json.RawMessage {
	r := map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
	if len(meta) > 0 {
		r["_meta"] = meta
	}
	b, _ := json.Marshal(r)
	return b
}

// callReply turns a gateway result into the JSON-RPC answer for a
// tools/call request. upstreamErr is the server's own JSON-RPC error, if
// the tool call failed that way.
func callReply(id json.RawMessage, res Result, upstreamErr *rpcError) []byte {
	meta := map[string]any{"kestiro/status": res.Status}
	if res.SessionID != "" {
		meta["kestiro/session_id"] = res.SessionID
	}
	switch res.Status {
	case engine.StatusOK:
		if len(res.Output) > 0 {
			return resultResponse(id, res.Output)
		}
		return resultResponse(id, toolResult("", false, meta))
	case engine.StatusWithheld:
		msg := engine.Placeholder
		if res.UserMessage != "" && res.UserMessage != msg {
			msg = msg + " " + res.UserMessage
		}
		return resultResponse(id, toolResult(msg, false, meta))
	case engine.StatusPending:
		meta["kestiro/ticket_id"] = res.ApprovalID
		pending := res.AgentResult()
		text := res.UserMessage + " Ask for the same call again once it is approved; it then runs once."
		return resultResponse(id, toolResult(text+"\n"+string(pending), true, meta))
	case engine.StatusError:
		if upstreamErr != nil {
			return encode(&rpcMessage{ID: id, Error: upstreamErr})
		}
		return resultResponse(id, toolResult(res.UserMessage, true, meta))
	}
	msg := res.UserMessage
	if msg == "" {
		msg = "Kestiro refused this call."
	}
	return resultResponse(id, toolResult(msg, true, meta))
}

// failClosedReply answers a tools/call that Kestiro could not check.
func failClosedReply(id json.RawMessage, err error) []byte {
	return resultResponse(id, toolResult("Kestiro could not check this call, so it was not run: "+err.Error(), true,
		map[string]any{"kestiro/status": engine.StatusError}))
}

// listFailClosedReply answers a tools/list that Kestiro could not check:
// the list is not passed on, because unchecked tools could be changed,
// shadowed or poisoned.
func listFailClosedReply(id json.RawMessage, server string, err error) []byte {
	return errorResponse(id, codeInternal, "Kestiro could not check the tools "+server+" offers, so the list was not passed on. Try again; if it keeps failing, run: kestiro guard status",
		map[string]any{"status": engine.StatusError, "detail": redact.String(err.Error())})
}

// stoppedReply refuses a non-tool request while the agent is stopped.
func stoppedReply(id json.RawMessage, msg string) []byte {
	return errorResponse(id, codeStopped, msg, map[string]any{"status": "stopped"})
}

// mayPassWhileStopped lists requests that are still answered while an
// agent is stopped, so clients can connect and see the refusals.
func mayPassWhileStopped(method string) bool {
	switch method {
	case "initialize", "ping":
		return true
	}
	return false
}
