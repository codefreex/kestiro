// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package dbproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

func ops(cmd, dir string) string {
	var out []string
	for _, c := range CommandStatements(cmd, dir) {
		out = append(out, c.SQL.Op)
	}
	return strings.Join(out, " ")
}

func TestCommandStatements(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"drop.sql": "BEGIN; DROP TABLE users; COMMIT;", "look.sql": "select 1;"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ cmd, want string }{
		{`psql -c "DROP TABLE users"`, "drop"},
		{`psql -c 'delete from users'`, "delete"},
		{`psql -Atc "select count(*) from users where note = 'drop table x'"`, "select"},
		{`psql -h db.example.com -U app -d shop --command="truncate orders; select 1"`, "truncate select"},
		{`psql "postgres://u:p@db.example.com/shop" -c "alter table a add b int"`, "alter"},
		{`PGPASSWORD=x sudo -u postgres psql shop -c "update a set b=1"`, "update"},
		{`docker exec -i db psql -U app -c "DROP TABLE a"`, "drop"},
		{`kubectl exec pod/db -- psql -c 'drop schema public cascade'`, "drop"},
		{`ssh db "psql -c 'DROP TABLE a'"`, "drop"},
		{`bash -c "cd /tmp && psql -c \"DROP TABLE a\""`, "drop"},
		{`echo "drop table a;" | psql shop`, "drop"},
		{"psql shop <<EOF\nselect 1;\ndrop table a;\nEOF", "select drop"},
		{`psql shop <<< "drop table a"`, "drop"},
		{`psql -f drop.sql`, "begin drop commit"},
		{`psql shop < drop.sql && echo done`, "begin drop commit"},
		{`cat look.sql | psql shop`, "select"},
		{`psql -f gone.sql`, "dynamic"},
		{`pg_dump other | psql shop`, "dynamic"},
		{`psql -c "$SQL"`, "dynamic"},
		{`psql -c "select * from a where id = $ID"`, "select"},
		{`psql -c '\dt'`, ""},
		{`psql -c '\! rm x'`, "dynamic"},
		{`psql -l`, ""},
		{`psql --version`, ""},
		{`mysql -uroot -psecret shop -e "DROP TABLE users"`, "drop"},
		{`mysql -e"delete from a where id=1"`, "delete"},
		{`mariadb --execute="alter table a drop b" shop`, "alter"},
		{"mysql shop -Be 'select `drop` from a'", "select"},
		{`mysql shop < drop.sql`, "begin drop commit"},
		{`mysqladmin -f drop shop`, "drop"},
		{`sqlite3 app.db "DELETE FROM users"`, "delete"},
		{`sqlite3 app.db 'select 1' && ls`, "select"},
		{`sqlite3 app.db ".read drop.sql"`, "begin drop commit"},
		{`sqlite3 app.db ".tables"`, ""},
		{`sqlite3 -header -separator , app.db "select 1"`, "select"},
		{`grep "psql -c" README.md`, ""},
		{`npm install mysql2`, ""},
		{`echo "run mysql -e later"`, ""},
		{`ls`, ""},
	} {
		if got := ops(c.cmd, dir); got != c.want {
			t.Errorf("%s: %q, want %q", c.cmd, got, c.want)
		}
	}
}

// The rules of the database proxy hold for statements given to psql, mysql
// and sqlite3 on the command line, also under a policy that lets the agent
// use the shell freely.
func TestREQ_GRD003_CommandLineSQLFollowsDatabaseRules(t *testing.T) {
	load := func(mode string) *engine.Engine {
		raw := []byte(`version: 1
mode: ` + mode + `
defaults: { read: allow, write: allow }
rules:
  - id: no-customer-deletes
    when: { sql.op: [delete], args.table: { eq: customers } }
    then: { deny: { message: Customers are never deleted. } }
  - id: shell
    when: { tool: shell }
    then: allow
`)
		p, err := policy.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		c, err := policy.Compile(p, raw, "local")
		if err != nil {
			t.Fatal(err)
		}
		return &engine.Engine{Policy: policy.NewSet(c)}
	}
	e := load("enforce")
	for _, c := range []struct {
		cmd  string
		want policy.Action
		rule string
	}{
		{`psql -c "drop table users"`, policy.RequireApproval, RuleSchemaChange},
		{`mysql -e "update users set a=1"`, policy.RequireApproval, RuleNoWhere},
		{`sqlite3 a.db "delete from users where 1=1"`, policy.RequireApproval, RuleNoWhere},
		{`psql -c "do $$ begin perform 1; end $$"`, policy.RequireApproval, RuleCodeBlock},
		{`psql -c "delete from customers where id=4"`, policy.Deny, "no-customer-deletes"},
		{`psql -c "delete from orders where id=4"`, policy.Allow, "shell"},
		{`psql -c "select * from users"`, policy.Allow, "shell"},
		{`psql -c 'create temp table x as select 1'`, policy.Allow, "shell"},
	} {
		d := e.Decide(&engine.Call{AgentID: "a", Tool: "shell", Command: c.cmd})
		if d.Action != c.want || d.RuleID != c.rule {
			t.Errorf("%s: %s by %s, want %s by %s", c.cmd, d.Action, d.RuleID, c.want, c.rule)
		}
		// The same for a shell tool of an MCP server.
		d = e.Decide(&engine.Call{AgentID: "a", Tool: "shell", Args: map[string]any{"command": c.cmd}})
		if d.Action != c.want {
			t.Errorf("as an argument, %s: %s, want %s", c.cmd, d.Action, c.want)
		}
	}
	d := load("monitor").Decide(&engine.Call{AgentID: "a", Tool: "shell", Command: `psql -c "drop table users"`})
	if d.Action != policy.Allow || d.WouldBe != policy.RequireApproval {
		t.Errorf("monitor mode: %+v", d)
	}
}

func FuzzCommandStatements(f *testing.F) {
	f.Add(`psql -c "drop table a" <<EOF`)
	f.Add("mysql <<'X' | sqlite3 `a` $(b) <(c\nX")
	f.Fuzz(func(t *testing.T, s string) { CommandStatements("psql "+s, "") })
}
