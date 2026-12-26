// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"encoding/base64"
	"maps"
	"net"
	"reflect"
	"testing"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
)

// browser is the person's browser with a passkey, set up through the API
// the first time.
func (e *testEnv) browser() *approvalstest.Browser {
	t := e.t
	t.Helper()
	if e.passkey != nil {
		return e.passkey
	}
	_, port, _ := net.SplitHostPort(e.addr)
	b := approvalstest.NewBrowser(t, "http://localhost:"+port)
	if r := e.send("POST", "/api/v1/confirm-devices", e.newDevice(b)); r.StatusCode != 201 {
		t.Fatalf("set up the device: %d %s", r.StatusCode, r.body)
	}
	e.passkey = b
	return b
}

func (e *testEnv) newDevice(b *approvalstest.Browser) map[string]any {
	e.t.Helper()
	var start ConfirmDeviceStart
	e.send("POST", "/api/v1/confirm-devices/start", nil).json(e.t, &start)
	att, client := b.Create(start.Challenge)
	return map[string]any{"label": "Test browser", "challenge": start.Challenge, "attestation": att, "client_data": client}
}

// approveWithDevice answers a request the way the console does.
func (e *testEnv) approveWithDevice(id string) resp {
	e.t.Helper()
	b := e.browser()
	var c ApprovalConfirmation
	e.get("/api/v1/approvals/"+id+"/confirmation").json(e.t, &c)
	p := b.Get(c.Challenge)
	return e.send("POST", "/api/v1/approvals/"+id+"/decide", map[string]any{"decision": "approve",
		"confirmation": DeviceConfirmation{DeviceID: p.KeyID, ClientData: p.ClientData, AuthenticatorData: p.AuthenticatorData, Signature: p.Signature}})
}

// sendConfirmed sends a request that needs the person's device: the first
// try must be refused, then the person confirms and it goes through.
func (e *testEnv) sendConfirmed(method, path string, body map[string]any) resp {
	t := e.t
	t.Helper()
	r := e.send(method, path, body)
	p := problemOf(t, r)
	if r.StatusCode != 403 || p.Code != "device_confirmation" || p.ApprovalID == "" {
		t.Fatalf("%s %s went ahead without a device: %d %s", method, path, r.StatusCode, r.body)
	}
	if r := e.approveWithDevice(p.ApprovalID); r.StatusCode != 200 {
		t.Fatalf("confirm: %d %s", r.StatusCode, r.body)
	}
	body = maps.Clone(body)
	body["approval_id"] = p.ApprovalID
	return e.send(method, path, body)
}

// TestREQ_GAP077_ConsoleNeedsTheDevice: a program with the console's session
// cannot lift a stop or approve a gate; a passkey answer lifts this stop
// once.
func TestREQ_GAP077_ConsoleNeedsTheDevice(t *testing.T) {
	e := newTestEnv(t)
	stop := func() {
		if r := e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "agent", "target": "billing-bot"}); r.StatusCode != 200 {
			t.Fatalf("stop: %d", r.StatusCode)
		}
	}
	resume := map[string]any{"scope": "agent", "target": "billing-bot", "reason": "fixed the refund loop"}
	stop()
	first := problemOf(t, e.send("POST", "/api/v1/guard/resume", resume))
	if first.Code != "device_confirmation" {
		t.Fatalf("resume without a device: %+v", first)
	}
	// Approving it as any other request is refused too.
	r := e.send("POST", "/api/v1/approvals/"+first.ApprovalID+"/decide", map[string]any{"decision": "approve"})
	if p := problemOf(t, r); r.StatusCode != 403 || p.Code != "device_confirmation" || p.ApprovalID != first.ApprovalID {
		t.Fatalf("approved without a device: %d %s", r.StatusCode, r.body)
	}
	again := maps.Clone(resume)
	again["approval_id"] = first.ApprovalID
	if r := e.send("POST", "/api/v1/guard/resume", again); r.StatusCode != 409 {
		t.Fatalf("an unanswered request lifted the stop: %d %s", r.StatusCode, r.body)
	}

	if r := e.approveWithDevice(first.ApprovalID); r.StatusCode != 200 {
		t.Fatalf("confirm: %d %s", r.StatusCode, r.body)
	}
	// The confirmation is for this agent's stop, not another one.
	if _, stopped := e.srv.kill.Stopped("billing-bot", ""); !stopped {
		t.Fatal("the confirmation alone lifted the stop")
	}
	if r := e.send("POST", "/api/v1/guard/resume", again); r.StatusCode != 200 {
		t.Fatalf("resume: %d %s", r.StatusCode, r.body)
	}
	stop()
	if r := e.send("POST", "/api/v1/guard/resume", again); r.StatusCode != 409 {
		t.Fatalf("an old confirmation lifted a new stop: %d %s", r.StatusCode, r.body)
	}

	// A passkey made or used on another page of this computer is refused.
	other := approvalstest.NewBrowser(t, "http://localhost:3000")
	if r := e.send("POST", "/api/v1/confirm-devices", e.newDevice(other)); r.StatusCode != 422 {
		t.Fatalf("a passkey from another page: %d %s", r.StatusCode, r.body)
	}
	stale := e.newDevice(approvalstest.NewBrowser(t, "http://localhost:1"))
	stale["challenge"] = []byte("made up")
	if r := e.send("POST", "/api/v1/confirm-devices", stale); r.StatusCode != 409 {
		t.Fatalf("a made-up challenge: %d", r.StatusCode)
	}

	// A second device needs the first; so does taking one away.
	b := e.browser()
	second := approvalstest.NewBrowser(t, b.Origin)
	if r := e.sendConfirmed("POST", "/api/v1/confirm-devices", e.newDevice(second)); r.StatusCode != 201 {
		t.Fatalf("second device: %d %s", r.StatusCode, r.body)
	}
	var list ConfirmDevices
	e.get("/api/v1/confirm-devices").json(t, &list)
	if len(list.Items) != 2 || list.Address != b.Origin || list.Items[0].Kind != approvals.DevicePasskey {
		t.Fatalf("devices: %+v", list)
	}
	p := problemOf(t, e.send("DELETE", "/api/v1/confirm-devices/"+second.ID(), nil))
	if p.Code != "device_confirmation" {
		t.Fatalf("removed without a device: %+v", p)
	}
	e.approveWithDevice(p.ApprovalID)
	if r := e.send("DELETE", "/api/v1/confirm-devices/"+second.ID()+"?approval_id="+p.ApprovalID, nil); r.StatusCode != 204 {
		t.Fatalf("remove: %d %s", r.StatusCode, r.body)
	}
}

func TestDevices_GoTypesMatchConsoleTypes(t *testing.T) {
	fields, bases := tsInterfaces(t)
	for name, v := range map[string]any{"ConfirmDevice": ConfirmDevice{}, "ConfirmDevices": ConfirmDevices{}, "ConfirmDeviceStart": ConfirmDeviceStart{},
		"ApprovalConfirmation": ApprovalConfirmation{}, "DeviceConfirmation": DeviceConfirmation{}} {
		if _, ok := fields[name]; !ok {
			t.Errorf("types.ts has no interface %s", name)
			continue
		}
		for _, msg := range compareShapes(name, tsFields(name, fields, bases), goFields(reflect.TypeOf(v)), false) {
			t.Error(msg)
		}
	}
	// Bytes travel as standard base64, as the console sends them.
	if base64.StdEncoding.EncodeToString([]byte{0xfb, 0xff}) != "+/8=" {
		t.Fatal("base64")
	}
}
