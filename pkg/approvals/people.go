// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("approvals", 3, `
CREATE TABLE approval_people(
	name       TEXT PRIMARY KEY,
	email      TEXT NOT NULL DEFAULT '',
	slack_team TEXT NOT NULL DEFAULT '',
	slack_user TEXT NOT NULL DEFAULT '',
	roles      TEXT NOT NULL DEFAULT '[]',
	added_at   TEXT NOT NULL,
	added_by   TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX approval_people_slack ON approval_people(slack_team, slack_user) WHERE slack_user<>'';`)
}

// Person is someone who may answer requests. The list says who an alert goes
// to, and which Slack member is which approver.
type Person struct {
	// Name is the approver name used in policies and in the audit trail.
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
	// SlackTeam and SlackUser identify the Slack member (T... and U...).
	SlackTeam string    `json:"slack_team,omitempty"`
	SlackUser string    `json:"slack_user,omitempty"`
	Roles     []string  `json:"roles"`
	AddedAt   time.Time `json:"added_at,omitzero"`
	AddedBy   string    `json:"added_by,omitempty"`
}

// ErrNoPerson means the name or the Slack member is not on the list.
var ErrNoPerson = errors.New("this person is not on the list of approvers")

// SavePerson adds or changes a person.
func (s *Service) SavePerson(ctx context.Context, p Person, by string) (Person, error) {
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	p.Email = strings.TrimSpace(p.Email)
	p.SlackTeam, p.SlackUser = strings.TrimSpace(p.SlackTeam), strings.TrimSpace(p.SlackUser)
	switch {
	case p.Name == "":
		return Person{}, errors.New("give the approver's name")
	case len(p.Name) > 100 || strings.ContainsAny(p.Name, "\r\n\t") || strings.HasPrefix(p.Name, "role:"):
		return Person{}, errors.New("this is not a usable approver name")
	case p.SlackUser != "" && !notify.SlackUserID(p.SlackUser):
		return Person{}, errors.New("a Slack member id starts with U or W, for example U012AB3CD (in Slack: profile, More, Copy member ID)")
	}
	if p.Email != "" {
		a, err := mail.ParseAddress(p.Email)
		if err != nil || strings.ContainsAny(p.Email, "\r\n") {
			return Person{}, fmt.Errorf("%q is not a valid email address", p.Email)
		}
		p.Email = a.Address
	}
	roles := []string{}
	for _, r := range p.Roles {
		if r = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(r, "role:"))); r != "" {
			roles = append(roles, r)
		}
	}
	p.Roles = roles
	b, _ := json.Marshal(roles)
	_, err := s.db.ExecContext(ctx, `INSERT INTO approval_people(name,email,slack_team,slack_user,roles,added_at,added_by) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET email=excluded.email, slack_team=excluded.slack_team, slack_user=excluded.slack_user, roles=excluded.roles`,
		p.Name, p.Email, p.SlackTeam, p.SlackUser, string(b), s.now().UTC().Format(tsFormat), by)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return Person{}, errors.New("this Slack member already stands for another approver")
		}
		return Person{}, fmt.Errorf("save approver: %w", err)
	}
	_ = s.event(ctx, s.db, "person:"+p.Name, by, "person_saved", "email "+p.Email+", Slack member "+p.SlackUser)
	return s.Person(ctx, p.Name)
}

// RemovePerson takes a person off the list.
func (s *Service) RemovePerson(ctx context.Context, name, by string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	res, err := s.db.ExecContext(ctx, `DELETE FROM approval_people WHERE name=?`, name)
	if err != nil {
		return fmt.Errorf("remove approver: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoPerson
	}
	return s.event(ctx, s.db, "person:"+name, by, "person_removed", "")
}

const personCols = `name,email,slack_team,slack_user,roles,added_at,added_by`

func scanPerson(sc interface{ Scan(...any) error }) (Person, error) {
	var p Person
	var roles, at string
	if err := sc.Scan(&p.Name, &p.Email, &p.SlackTeam, &p.SlackUser, &roles, &at, &p.AddedBy); err != nil {
		return p, err
	}
	p.AddedAt, _ = time.Parse(time.RFC3339Nano, at)
	return p, json.Unmarshal([]byte(roles), &p.Roles)
}

// Person returns one person by name.
func (s *Service) Person(ctx context.Context, name string) (Person, error) {
	p, err := scanPerson(s.db.QueryRowContext(ctx, `SELECT `+personCols+` FROM approval_people WHERE name=?`, strings.ToLower(strings.TrimSpace(name))))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNoPerson
	}
	return p, err
}

// SlackPerson returns the approver a Slack member stands for. A person saved
// without a workspace id is found in any workspace the app is installed in.
func (s *Service) SlackPerson(ctx context.Context, team, user string) (Person, error) {
	if user == "" {
		return Person{}, ErrNoPerson
	}
	p, err := scanPerson(s.db.QueryRowContext(ctx, `SELECT `+personCols+` FROM approval_people WHERE slack_user=? AND slack_team IN (?,'') ORDER BY slack_team DESC LIMIT 1`, user, team))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNoPerson
	}
	return p, err
}

// People lists everyone, by name.
func (s *Service) People(ctx context.Context) ([]Person, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+personCols+` FROM approval_people ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list approvers: %w", err)
	}
	defer rows.Close()
	out := []Person{}
	for rows.Next() {
		p, err := scanPerson(rows)
		if err != nil {
			return nil, fmt.Errorf("list approvers: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// WhoMayApprove lists the known people who may approve a request.
func (s *Service) WhoMayApprove(ctx context.Context, r Record) ([]Person, error) {
	all, err := s.People(ctx)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, p := range all {
		if !strings.EqualFold(p.Name, r.Who) && r.mayApprove(Decision{By: p.Name, Roles: p.Roles}) {
			out = append(out, p)
		}
	}
	return out, nil
}
