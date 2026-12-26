// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cloudclient

import (
	"errors"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// PreviousKey is a policy key the organization no longer signs with.
type PreviousKey struct {
	KeyID     string    `json:"key_id"`
	PublicKey string    `json:"public_key"`
	RetiredAt time.Time `json:"retired_at"`
	// AcceptUntil ends the overlap in which a machine follows the change by
	// itself. It equals RetiredAt when the key was exposed.
	AcceptUntil time.Time `json:"accept_until"`
	Exposed     bool      `json:"exposed"`
	NextKeyID   string    `json:"next_key_id"`
	// Statement is signed with this key and names the next one; empty when the
	// key was exposed, because then it proves nothing.
	Statement string `json:"statement,omitempty"`
}

// ErrPolicyKeyChanged is returned by FollowPolicyKey when the organization
// signs with a key this computer has no reason to trust.
var ErrPolicyKeyChanged = errors.New("your organization signs its rules with a new key, and this computer cannot confirm it. The rules it has stay in force. To trust the new key, run: kestiro cloud link --force")

// FollowPolicyKey compares the organization's policy key with the one this
// computer trusts since it was linked. A new key is trusted only when the
// trusted one signed the change. changed is true when p has to be saved.
func (p *Profile) FollowPolicyKey(st *ControlState, now time.Time) (changed bool, err error) {
	if st.SigningKey.KeyID == "" {
		return false, nil // an older server
	}
	if p.SigningKey == nil {
		k := st.SigningKey
		p.SigningKey = &k // linked before keys were kept
		return true, nil
	}
	if p.SigningKey.KeyID == st.SigningKey.KeyID && p.SigningKey.PublicKey == st.SigningKey.PublicKey {
		return false, nil
	}
	pinned, err := policy.ParsePublicKey(p.SigningKey.PublicKey, p.SigningKey.KeyID)
	if err != nil {
		return false, ErrPolicyKeyChanged
	}
	statements := make([][]byte, 0, len(st.PreviousKeys))
	for _, k := range st.PreviousKeys {
		if !k.Exposed && k.Statement != "" {
			statements = append(statements, []byte(k.Statement))
		}
	}
	next, err := policy.FollowKeyChanges(pinned, statements, now)
	if err != nil {
		return false, err
	}
	want, err := policy.ParsePublicKey(st.SigningKey.PublicKey, st.SigningKey.KeyID)
	if err != nil || !next.Equal(want) {
		return false, ErrPolicyKeyChanged
	}
	k := st.SigningKey
	p.SigningKey = &k
	return true, nil
}
