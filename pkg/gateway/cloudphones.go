// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/cloudclient/cloudsig"
	"github.com/codefreex/kestiro/pkg/store"
)

// Phones and gates (GAP-077).
//
// Any answer signed by the organization is good for an ordinary held
// action. A gate (moving money, applying a recovery, rotating a key) needs
// more: a phone whose own key this computer trusts. A person at the
// computer compares the code shown here with the code on the phone once,
// so not even Kestiro Cloud could make up such an approval.

// CloudPhone is a phone that answered a request of this computer.
type CloudPhone struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Person    string     `json:"person"`
	Code      string     `json:"code"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	TrustedAt *time.Time `json:"trusted_at,omitempty"`
	TrustedBy string     `json:"trusted_by,omitempty"`

	publicKey string
}

// UntrustedPhoneError says that a gate was approved on a phone this
// computer does not trust yet.
type UntrustedPhoneError struct{ Phone CloudPhone }

func (e *UntrustedPhoneError) Error() string {
	return fmt.Sprintf("approved on %s by %s, but this computer does not trust that phone yet. If the phone shows the code %s, run: kestiro cloud phones trust %s",
		e.Phone.Name, e.Phone.Person, e.Phone.Code, e.Phone.Code)
}

// PhoneCode is the short code people compare: the first 12 characters of
// the phone key's hash, in groups of four.
func PhoneCode(publicKey string) string {
	id, err := cloudsig.PhoneKeyID(publicKey)
	if err != nil || len(id) < 12 {
		return ""
	}
	id = strings.ToUpper(id[:12])
	return id[:4] + "-" + id[4:8] + "-" + id[8:]
}

const phoneCols = `id,name,person,public_key,first_seen,last_seen,trusted_at,trusted_by`

func scanPhone(sc interface{ Scan(...any) error }) (CloudPhone, error) {
	var p CloudPhone
	var first, last string
	var trusted sql.NullString
	if err := sc.Scan(&p.ID, &p.Name, &p.Person, &p.publicKey, &first, &last, &trusted, &p.TrustedBy); err != nil {
		return p, err
	}
	p.Code = PhoneCode(p.publicKey)
	p.FirstSeen, _ = time.Parse(time.RFC3339Nano, first)
	p.LastSeen, _ = time.Parse(time.RFC3339Nano, last)
	if trusted.Valid {
		t, _ := time.Parse(time.RFC3339Nano, trusted.String)
		p.TrustedAt = &t
	}
	return p, nil
}

// CloudPhones lists the phones that answered requests of this computer.
func CloudPhones(ctx context.Context, db *store.DB) ([]CloudPhone, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+phoneCols+` FROM cloud_phones ORDER BY last_seen DESC`)
	if err != nil {
		return nil, fmt.Errorf("read the phones: %w", err)
	}
	defer rows.Close()
	out := []CloudPhone{}
	for rows.Next() {
		p, err := scanPhone(rows)
		if err != nil {
			return nil, fmt.Errorf("read the phones: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ErrNoPhone means no known phone has that code.
var ErrNoPhone = errors.New("no phone with that code has answered a request of this computer")

// TrustPhone lets a phone approve gates on this computer (trust) or takes
// that back. code is the code shown on the phone, or its id.
func TrustPhone(ctx context.Context, db *store.DB, code, by string, trust bool) (CloudPhone, error) {
	p, err := FindPhone(ctx, db, code)
	if err != nil {
		return p, err
	}
	var at any
	if trust {
		at = time.Now().UTC().Format(cloudTime)
	} else {
		by = ""
	}
	if _, err := db.ExecContext(ctx, `UPDATE cloud_phones SET trusted_at=?, trusted_by=? WHERE id=? AND public_key=?`, at, by, p.ID, p.publicKey); err != nil {
		return p, fmt.Errorf("save the phone: %w", err)
	}
	return scanPhone(db.QueryRowContext(ctx, `SELECT `+phoneCols+` FROM cloud_phones WHERE id=?`, p.ID))
}

// FindPhone finds a phone by the code shown on it, or by its id.
func FindPhone(ctx context.Context, db *store.DB, code string) (CloudPhone, error) {
	list, err := CloudPhones(ctx, db)
	if err != nil {
		return CloudPhone{}, err
	}
	norm := func(s string) string { return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), "-", "")) }
	for _, p := range list {
		if norm(code) != "" && (norm(p.Code) == norm(code) || p.ID == strings.TrimSpace(code)) {
			return p, nil
		}
	}
	return CloudPhone{}, ErrNoPhone
}

// seePhone remembers the phone of a checked answer. A phone id that comes
// back with another key is refused.
func seePhone(ctx context.Context, db *store.DB, d *cloudsig.Decision) error {
	now := time.Now().UTC().Format(cloudTime)
	if _, err := db.ExecContext(ctx, `INSERT INTO cloud_phones(id,name,person,public_key,first_seen,last_seen) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, name=excluded.name, person=excluded.person WHERE public_key=excluded.public_key`,
		d.Phone.ID, d.Phone.Name, d.Person, d.Phone.PublicKey, now, now); err != nil {
		return fmt.Errorf("remember the phone: %w", err)
	}
	var key string
	if err := db.QueryRowContext(ctx, `SELECT public_key FROM cloud_phones WHERE id=?`, d.Phone.ID).Scan(&key); err != nil {
		return fmt.Errorf("remember the phone: %w", err)
	}
	if key != d.Phone.PublicKey {
		return fmt.Errorf("the phone %s came back with a different key, so its answer was refused; pair it again", d.Phone.Name)
	}
	return nil
}

func phoneTrusted(ctx context.Context, db *store.DB, ph *cloudsig.Phone) error {
	p, err := scanPhone(db.QueryRowContext(ctx, `SELECT `+phoneCols+` FROM cloud_phones WHERE id=? AND public_key=?`, ph.ID, ph.PublicKey))
	if err != nil {
		return fmt.Errorf("look up the phone: %w", err)
	}
	if p.TrustedAt == nil {
		return &UntrustedPhoneError{Phone: p}
	}
	return nil
}

// PhoneVerifier accepts the signed answer of a trusted phone as the
// device confirmation of a gate. It checks everything again from the
// statement itself, so no caller can claim a confirmation that is not
// there.
type PhoneVerifier struct {
	DB   *store.DB
	Home string
}

// Verify implements approvals.PresenceVerifier. msg is the message of the
// local request (approvals.PresenceMessage), which names its id, its digest
// and the answer.
func (v PhoneVerifier) Verify(ctx context.Context, _ string, msg []byte, p approvals.Presence) (string, error) {
	prof, err := cloudclient.LoadProfile(v.Home)
	if err != nil {
		return "", err
	}
	parts := strings.Split(string(msg), "\n")
	if len(parts) < 4 {
		return "", errors.New("the request cannot be confirmed by a phone")
	}
	rec := approvals.Record{Request: approvals.Request{ID: parts[1], Digest: parts[2]}}
	d, err := checkAnswer(prof, rec, "", string(p.Signature))
	if err != nil {
		return "", err
	}
	if d.Phone == nil || d.Phone.ID != p.KeyID || d.Answer != parts[3] {
		return "", errors.New("the answer was not given on a phone")
	}
	if err := phoneTrusted(ctx, v.DB, d.Phone); err != nil {
		return "", err
	}
	return d.Phone.ID, nil
}
