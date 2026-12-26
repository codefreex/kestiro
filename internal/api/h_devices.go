// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
)

// Device confirmation (GAP-077). Moving money, writing a recovery, raising
// what automation may do and lifting a stop need more than a click: the
// browser asks the person for a fingerprint, a face or a PIN, and signs
// this exact action. A program that reached the console cannot do that.

// ConfirmDevice is something a person confirms with.
type ConfirmDevice struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"` // passkey, passphrase
	Label     string     `json:"label"`
	AddedAt   time.Time  `json:"added_at"`
	WorksFrom *time.Time `json:"works_from,omitempty"`
}

// ConfirmDevices lists them.
type ConfirmDevices struct {
	Items []ConfirmDevice `json:"items"`
	// Address is where the console can use a passkey. Browsers refuse them
	// on 127.0.0.1.
	Address string `json:"address"`
}

// ConfirmDeviceStart is what the browser needs to make a passkey.
type ConfirmDeviceStart struct {
	Challenge []byte   `json:"challenge"`
	SiteID    string   `json:"site_id"`
	PersonID  []byte   `json:"person_id"`
	Person    string   `json:"person"`
	Exclude   []string `json:"exclude"`
}

// ApprovalConfirmation is what the browser needs to confirm one request.
type ApprovalConfirmation struct {
	ApprovalID string `json:"approval_id"`
	Title      string `json:"title"`
	Summary    string `json:"summary,omitempty"`
	State      string `json:"state"`
	Needed     bool   `json:"needed"`
	// Command answers the request in a terminal instead.
	Command   string          `json:"command"`
	Challenge []byte          `json:"challenge"`
	SiteID    string          `json:"site_id"`
	Address   string          `json:"address"`
	Devices   []ConfirmDevice `json:"devices"`
	ExpiresAt time.Time       `json:"expires_at"`
}

// DeviceConfirmation is the browser's signed answer.
type DeviceConfirmation struct {
	DeviceID          string `json:"device_id"`
	ClientData        []byte `json:"client_data"`
	AuthenticatorData []byte `json:"authenticator_data"`
	Signature         []byte `json:"signature"`
}

func (c *DeviceConfirmation) presence() *approvals.Presence {
	if c == nil {
		return nil
	}
	return &approvals.Presence{KeyID: c.DeviceID, ClientData: c.ClientData, AuthenticatorData: c.AuthenticatorData, Signature: c.Signature}
}

// challenges are given out for new passkeys; each is good once, for five
// minutes.
type challenges struct {
	mu  sync.Mutex
	out map[string]time.Time
}

func (c *challenges) issue(now time.Time) []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.out == nil {
		c.out = map[string]time.Time{}
	}
	for k, t := range c.out {
		if now.After(t) || len(c.out) > 100 {
			delete(c.out, k)
		}
	}
	c.out[string(b)] = now.Add(5 * time.Minute)
	return b
}

func (c *challenges) use(b []byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.out[string(b)]
	delete(c.out, string(b))
	return ok && now.Before(t)
}

// mountDevices registers device confirmation. routes() calls it once.
func (s *Server) mountDevices(mux *http.ServeMux) {
	const v = "/api/v1"
	person := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(f)) }
	mux.HandleFunc("GET "+v+"/confirm-devices", s.hListDevices)
	person("POST "+v+"/confirm-devices/start", s.hStartDevice)
	person("POST "+v+"/confirm-devices", s.hAddDevice)
	person("DELETE "+v+"/confirm-devices/{device_id}", s.hRemoveDevice)
	mux.HandleFunc("GET "+v+"/approvals/{approval_id}/confirmation", s.hConfirmation)
	s.appr.ConfirmOn(s.passkeyOrigins)
}

// passkeyOrigins are the console's own addresses on localhost. A page on
// another port of this computer is not one of them.
func (s *Server) passkeyOrigins() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for o := range s.orig {
		if strings.HasPrefix(o, "http://"+approvals.PasskeyHost+":") {
			out = append(out, o)
		}
	}
	return out
}

func (s *Server) passkeyAddress() string {
	if o := s.passkeyOrigins(); len(o) > 0 {
		return slices.Min(o)
	}
	return ""
}

func confirmDevices(list []approvals.Device) []ConfirmDevice {
	out := []ConfirmDevice{}
	for _, d := range list {
		out = append(out, ConfirmDevice{ID: d.ID, Kind: d.Kind, Label: d.Label, AddedAt: d.AddedAt.UTC(), WorksFrom: d.WorksFrom})
	}
	return out
}

// GET /confirm-devices
func (s *Server) hListDevices(w http.ResponseWriter, r *http.Request) {
	list, err := s.appr.Devices(r.Context(), s.o.Actor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ConfirmDevices{Items: confirmDevices(list), Address: s.passkeyAddress()})
}

// POST /confirm-devices/start
func (s *Server) hStartDevice(w http.ResponseWriter, r *http.Request) {
	list, err := s.appr.Devices(r.Context(), s.o.Actor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := ConfirmDeviceStart{Challenge: s.challenges.issue(s.now()), SiteID: approvals.PasskeyHost, PersonID: []byte("kestiro:" + s.o.Actor), Person: s.o.Actor, Exclude: []string{}}
	for _, d := range list {
		if d.Kind == approvals.DevicePasskey {
			out.Exclude = append(out.Exclude, d.ID)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /confirm-devices
func (s *Server) hAddDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Label       string `json:"label"`
		Challenge   []byte `json:"challenge"`
		Attestation []byte `json:"attestation"`
		ClientData  []byte `json:"client_data"`
		ApprovalID  string `json:"approval_id"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	label := strings.TrimSpace(body.Label)
	if label == "" || len([]rune(label)) > 60 {
		writeProblem(w, r, invalidField("label", "Give the device a name of up to 60 characters."))
		return
	}
	if !s.challenges.use(body.Challenge, s.now()) {
		writeProblem(w, r, problemf("conflict", "Setting up the device took too long. Start again."))
		return
	}
	pk, err := approvals.ParsePasskey(body.Attestation, body.ClientData, body.Challenge, s.passkeyOrigins())
	if err != nil {
		writeProblem(w, r, invalidField("attestation", "The device could not be set up: "+err.Error()+"."))
		return
	}
	d, err := s.appr.EnrollPasskey(r.Context(), s.o.Actor, pk, label, body.ApprovalID)
	var need *approvals.NeedsDevice
	if errors.As(err, &need) {
		// The same key comes back once the person confirmed it.
		s.challenges.mu.Lock()
		s.challenges.out[string(body.Challenge)] = s.now().Add(5 * time.Minute)
		s.challenges.mu.Unlock()
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "confirm_device.added", "Added "+d.Label+" to the devices that can confirm", nil)
	writeJSON(w, http.StatusCreated, confirmDevices([]approvals.Device{d})[0])
}

// DELETE /confirm-devices/{device_id}
func (s *Server) hRemoveDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("device_id")
	if err := s.appr.RemoveConfirmed(r.Context(), s.o.Actor, id, r.URL.Query().Get("approval_id")); err != nil {
		if errors.Is(err, approvals.ErrNotFound) {
			writeProblem(w, r, problemf("not_found", "There is no such device."))
			return
		}
		s.fail(w, r, err)
		return
	}
	s.audit(r, "confirm_device.removed", "Removed a device that could confirm", nil)
	w.WriteHeader(http.StatusNoContent)
}

// GET /approvals/{approval_id}/confirmation
func (s *Server) hConfirmation(w http.ResponseWriter, r *http.Request) {
	rec, err := s.appr.Get(r.Context(), r.PathValue("approval_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := s.appr.Devices(r.Context(), s.o.Actor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	a := toApproval(rec)
	writeJSON(w, http.StatusOK, ApprovalConfirmation{ApprovalID: rec.ID, Title: a.Title, Summary: a.Summary, State: a.State, Needed: rec.Gate,
		Command: "kestiro guard approvals approve " + rec.ID, Challenge: approvals.PasskeyChallenge(rec, true), SiteID: approvals.PasskeyHost,
		Address: s.passkeyAddress(), Devices: confirmDevices(list), ExpiresAt: a.ExpiresAt})
}

// confirmed makes sure the person confirmed exactly this action on their
// device. It answers the request itself and returns false when they still
// have to.
func (s *Server) confirmed(w http.ResponseWriter, r *http.Request, req approvals.Request, approvalID string) bool {
	req.Source, req.Who = approvals.SourceAutonomy, "Kestiro"
	if req.Undo == "" {
		req.Undo = "Change it back here"
	}
	if _, err := s.appr.Confirmed(r.Context(), req, approvalID); err != nil {
		s.fail(w, r, err)
		return false
	}
	return true
}
