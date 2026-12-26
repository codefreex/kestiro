// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The devices a person confirms gates with, and the rules around them
// (GAP-077). The first device is taken on trust, like a first SSH key.
// After that a device is added or removed only with a confirmation from
// one that is already there. Someone who lost every device can start over;
// the new device then works after ResetWait.

// ResetWait is how long a device added after a reset has to wait. Whoever
// resets the devices without the person's knowledge gains nothing at once,
// and the person sees it.
const ResetWait = 24 * time.Hour

// Kinds of devices.
const (
	DevicePasskey    = "passkey"    // a browser on this computer
	DevicePassphrase = "passphrase" // a key opened with a passphrase, for terminals
)

const (
	kindDevice = "device"
	resetRow   = "reset"
)

// Device is something a person confirms gates with.
type Device struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Label   string    `json:"label"`
	AddedAt time.Time `json:"added_at"`
	// WorksFrom is later than now for a device added after a reset.
	WorksFrom *time.Time `json:"works_from,omitempty"`

	key string
}

// NeedsDevice says that a person must confirm an action on their device
// first. Decide the request with their confirmation, then try again with
// its id.
type NeedsDevice struct{ Request Record }

func (e *NeedsDevice) Error() string { return ErrStepUp.Error() }

// Unwrap lets errors.Is find ErrStepUp.
func (e *NeedsDevice) Unwrap() error { return ErrStepUp }

// Confirmed makes sure a person confirmed exactly this action on their
// device. Without an approval id it creates the request and returns
// *NeedsDevice; with one it uses the confirmation, once.
func (s *Service) Confirmed(ctx context.Context, req Request, approvalID string) (Record, error) {
	req.Gate = true
	if approvalID = strings.TrimSpace(approvalID); approvalID != "" {
		r, err := s.Get(ctx, approvalID)
		if err != nil {
			return Record{}, err
		}
		if r.Source != req.Source || r.Kind != req.Kind {
			return r, ErrDigestMismatch
		}
		return s.Consume(ctx, approvalID, req.Digest)
	}
	if req.Timeout <= 0 {
		req.Timeout = 5 * time.Minute
	}
	r, err := s.Request(ctx, req)
	if err != nil {
		return Record{}, err
	}
	return r, &NeedsDevice{Request: r}
}

// Devices lists what approver can confirm gates with, oldest first.
func (s *Service) Devices(ctx context.Context, approver string) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key_id,pubkey,label,added_at FROM approval_devices WHERE approver=? AND key_id<>? ORDER BY added_at,key_id`, normal(approver), resetRow)
	if err != nil {
		return nil, fmt.Errorf("read the devices: %w", err)
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		var d Device
		var at string
		if err := rows.Scan(&d.ID, &d.key, &d.Label, &at); err != nil {
			return nil, fmt.Errorf("read the devices: %w", err)
		}
		d.AddedAt, _ = time.Parse(tsFormat, at)
		if d.AddedAt.After(s.now()) {
			from := d.AddedAt
			d.WorksFrom = &from
		}
		d.Kind = DevicePassphrase
		if strings.HasPrefix(d.key, passkeyPrefix) {
			d.Kind = DevicePasskey
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func normal(approver string) string { return strings.ToLower(strings.TrimSpace(approver)) }

// EnrollPasskey registers a browser's passkey for approver. See enroll.
func (s *Service) EnrollPasskey(ctx context.Context, approver string, p *Passkey, label, approvalID string) (Device, error) {
	key, err := encodePasskey(p.Key)
	if err != nil {
		return Device{}, err
	}
	return s.enroll(ctx, approver, Device{ID: p.ID, Kind: DevicePasskey, Label: label, key: key}, approvalID)
}

// EnrollKey registers the key a passphrase opens for approver.
func (s *Service) EnrollKey(ctx context.Context, approver string, pub ed25519.PublicKey, label, approvalID string) (Device, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Device{}, errors.New("device key is not an Ed25519 public key")
	}
	return s.enroll(ctx, approver, Device{ID: DeviceKeyID(pub), Kind: DevicePassphrase, Label: label, key: base64.StdEncoding.EncodeToString(pub)}, approvalID)
}

// enroll adds a device. When approver already has one, that one must
// confirm: the first try returns *NeedsDevice, the next carries the id of
// the confirmed request.
func (s *Service) enroll(ctx context.Context, approver string, d Device, approvalID string) (Device, error) {
	if normal(approver) == "" {
		return d, ErrNoApprover
	}
	have, err := s.Devices(ctx, approver)
	if err != nil {
		return d, err
	}
	for _, x := range have {
		if x.ID == d.ID {
			return x, nil
		}
	}
	d.Label = strings.TrimSpace(d.Label)
	if len(have) > 0 {
		if _, err := s.Confirmed(ctx, Request{Source: SourceAutonomy, Kind: kindDevice, What: "Add " + d.Label + " to the devices that can confirm", Target: "Device confirmation on this computer",
			Who: "Kestiro", Digest: ActionDigest("device_add", normal(approver), d.ID, d.key)}, approvalID); err != nil {
			return d, err
		}
	}
	d.AddedAt = s.now().UTC()
	var reset string
	if err := s.db.QueryRowContext(ctx, `SELECT added_at FROM approval_devices WHERE approver=? AND key_id=?`, normal(approver), resetRow).Scan(&reset); err == nil {
		if t, err := time.Parse(tsFormat, reset); err == nil && t.Add(ResetWait).After(d.AddedAt) && len(have) == 0 {
			d.AddedAt = t.Add(ResetWait)
			from := d.AddedAt
			d.WorksFrom = &from
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO approval_devices(approver,key_id,pubkey,label,added_at) VALUES(?,?,?,?,?)`,
		normal(approver), d.ID, d.key, d.Label, d.AddedAt.Format(tsFormat)); err != nil {
		return d, fmt.Errorf("register device: %w", err)
	}
	return d, s.event(ctx, s.db, "device:"+shortID(d.ID), approver, "device_added", d.Label)
}

// RemoveConfirmed removes a device after another one, or the same one,
// confirmed it.
func (s *Service) RemoveConfirmed(ctx context.Context, approver, id, approvalID string) error {
	have, err := s.Devices(ctx, approver)
	if err != nil {
		return err
	}
	for _, d := range have {
		if d.ID != id {
			continue
		}
		if _, err := s.Confirmed(ctx, Request{Source: SourceAutonomy, Kind: kindDevice, What: "Remove " + d.Label + " from the devices that can confirm", Target: "Device confirmation on this computer",
			Who: "Kestiro", Digest: ActionDigest("device_remove", normal(approver), id)}, approvalID); err != nil {
			return err
		}
		if len(have) == 1 {
			// The next device is the first again; it must not become a way
			// around the wait of an earlier reset.
			return s.clearDevices(ctx, approver, "device_removed", d.Label, false)
		}
		return s.RemoveDevice(ctx, approver, id)
	}
	return ErrNotFound
}

// ResetDevices removes every device of approver, for someone who lost them
// all. A device added next works after ResetWait. It returns that time.
func (s *Service) ResetDevices(ctx context.Context, approver string) (time.Time, error) {
	return s.now().UTC().Add(ResetWait), s.clearDevices(ctx, approver, "devices_reset", "", true)
}

func (s *Service) clearDevices(ctx context.Context, approver, event, note string, reset bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("remove the devices: %w", err)
	}
	defer tx.Rollback()
	q, args := `DELETE FROM approval_devices WHERE approver=? AND key_id<>?`, []any{normal(approver), resetRow}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		return fmt.Errorf("remove the devices: %w", err)
	}
	if reset {
		if _, err := tx.ExecContext(ctx, `INSERT INTO approval_devices(approver,key_id,pubkey,label,added_at) VALUES(?,?,'','',?)
			ON CONFLICT(approver,key_id) DO UPDATE SET added_at=excluded.added_at`, normal(approver), resetRow, s.now().UTC().Format(tsFormat)); err != nil {
			return fmt.Errorf("remove the devices: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("remove the devices: %w", err)
	}
	return s.event(ctx, s.db, "devices:"+normal(approver), approver, event, note)
}
