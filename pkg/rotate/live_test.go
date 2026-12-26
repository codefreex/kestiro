// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests run against real servers when their addresses are given:
//
//	KESTIRO_TEST_DATABASES  addresses of administrators, separated by spaces
//	KESTIRO_TEST_AWS        a server that speaks the AWS IAM and STS APIs,
//	                        with KESTIRO_TEST_AWS_KEY=<id>:<secret>

func rotateFile(t *testing.T, c Credential, p Provider) (*Report, string) {
	t.Helper()
	env := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(env, []byte("KEY_ID="+c.ID+"\nVALUE="+c.Value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Rotate(context.Background(), Request{Old: c, Provider: p, Stores: []Store{&FileStore{Path: env}}, PollEvery: time.Second,
		Approve: func(context.Context, Plan) (string, error) { return "tester", nil }})
	if err != nil || rep.Outcome != OutcomeRotated || !rep.OldDead || !rep.NewWorks {
		t.Fatalf("report = %+v %v", rep, err)
	}
	b, _ := os.ReadFile(env)
	return rep, string(b)
}

// TestREQ_FIX017_DatabaseUsers rotates the password of a user in a real
// database, checks what the user can reach, and that a failed update leaves
// the old password working.
func TestREQ_FIX017_DatabaseUsers(t *testing.T) {
	addrs := strings.Fields(os.Getenv("KESTIRO_TEST_DATABASES"))
	if len(addrs) == 0 {
		t.Skip("KESTIRO_TEST_DATABASES is not set")
	}
	ctx := context.Background()
	for _, addr := range addrs {
		u, err := url.Parse(addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(u.Scheme+u.Port(), func(t *testing.T) {
			root, _ := DatabaseCredential(addr)
			setup := []string{"DROP TABLE IF EXISTS kst_orders", "CREATE TABLE kst_orders (id int, email varchar(80))"}
			if strings.HasPrefix(u.Scheme, "postgres") {
				setup = append(setup, "DROP ROLE IF EXISTS kst_app", "CREATE ROLE kst_app LOGIN PASSWORD 'OldPass1234567'", "GRANT SELECT, INSERT ON kst_orders TO kst_app")
			} else {
				setup = append(setup, "DROP USER IF EXISTS 'kst_app'@'%'", "CREATE USER 'kst_app'@'%' IDENTIFIED BY 'OldPass1234567'", "GRANT SELECT, INSERT ON kst_orders TO 'kst_app'@'%'")
				if u.Scheme == "mysql" {
					setup = append(setup, "GRANT APPLICATION_PASSWORD_ADMIN ON *.* TO 'kst_app'@'%'")
				}
			}
			d := &Database{}
			if err := d.with(ctx, root, func(q querier) error {
				for _, s := range setup {
					if err := q.exec(ctx, s); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			u.User = url.UserPassword("kst_app", "OldPass1234567")
			c, ok := DatabaseCredential(u.String())
			if !ok {
				t.Fatal("not a database address")
			}
			r, err := FindReach(ctx, c, Options{})
			if err != nil || !r.Live {
				t.Fatalf("reach = %+v %v", r, err)
			}
			found := false
			for _, a := range r.Access {
				found = found || a.Kind == "table" && strings.HasSuffix(a.Name, "kst_orders")
			}
			if !found || r.Level != "write" {
				t.Fatalf("reach = %+v", r)
			}
			// A place that cannot be updated: everything stays as it was.
			bad := &Database{}
			rep, err := Rotate(ctx, Request{Old: c, Provider: bad, Stores: []Store{brokenStore{}}, Approve: func(context.Context, Plan) (string, error) { return "tester", nil }})
			if err == nil || rep.Outcome != OutcomeAborted {
				t.Fatalf("report = %+v", rep)
			}
			if st, err := d.Check(ctx, c); err != nil || !st.Live {
				t.Fatalf("the old password does not work after a failed update: %+v %v", st, err)
			}
			p := &Database{}
			rep, file := rotateFile(t, c, p)
			if strings.Contains(file, "OldPass") || p.dual != (u.Scheme == "mysql") {
				t.Fatalf("both passwords kept = %v", p.dual)
			}
			if st, _ := d.Check(ctx, c); st.Live {
				t.Fatal("the old password still works")
			}
			if st, err := d.Check(ctx, *rep.New); err != nil || !st.Live {
				t.Fatalf("the new password does not work: %v", err)
			}
		})
	}
}

type brokenStore struct{}

func (brokenStore) Name() string                                             { return "a broken place" }
func (brokenStore) Ready(context.Context) error                              { return nil }
func (brokenStore) Contains(context.Context, Credential) (bool, bool, error) { return true, true, nil }
func (brokenStore) Replace(context.Context, Credential, Credential) error    { return os.ErrPermission }
func (brokenStore) Restore(context.Context, Credential, Credential) error    { return nil }

// TestREQ_FIX017_AWSServer rotates an access key on a server that speaks the
// AWS APIs and enforces them.
func TestREQ_FIX017_AWSServer(t *testing.T) {
	addr, key := os.Getenv("KESTIRO_TEST_AWS"), os.Getenv("KESTIRO_TEST_AWS_KEY")
	if addr == "" {
		t.Skip("KESTIRO_TEST_AWS is not set")
	}
	id, sec, _ := strings.Cut(key, ":")
	o := Options{Endpoints: Endpoints{AWSIAM: addr, AWSSTS: addr}}
	c := Credential{Provider: "aws", Kind: "AWS access key", ID: id, Value: sec}
	r, err := FindReach(context.Background(), c, o)
	if err != nil || !r.Live || r.Level != "admin" {
		t.Fatalf("reach = %+v %v", r, err)
	}
	t.Logf("%s; %v; limits %v", r.Summary, r.Access, r.Limits)
	p, _ := NewProvider("aws", o)
	rep, file := rotateFile(t, c, p)
	if strings.Contains(file, sec) || strings.Contains(file, id) || !strings.Contains(file, rep.New.ID) {
		t.Fatal("the file still holds the old key")
	}
}
