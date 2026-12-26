// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"fmt"
	"strings"
)

// Tables PostgreSQL 18 cannot write to its log the way Kestiro needs it.
//
// To hold whole earlier rows, a table's replica identity is FULL. From
// version 18 on PostgreSQL then refuses UPDATE and DELETE on a table whose
// generated columns a publication leaves out: virtual ones always, stored
// ones when the publication does not say publish_generated_columns = stored.
// That error would hit the customer's application, so such a table must never
// be recorded from the log, not even for a moment after somebody adds the
// column. An event trigger puts it back in the same transaction and records
// it with triggers; soon after, Kestiro goes back to triggers for the whole
// database, because one history should not come from two places for long.

// pgUnloggable lists the recorded tables this concerns: the table, its name
// and the publication of the customer that is in the way, if any.
const pgUnloggable = `SELECT c.oid AS rel, n.nspname || '.' || c.relname AS name, (SELECT min(o.pubname::text) FROM pg_publication_tables o JOIN pg_publication p ON p.pubname = o.pubname
			WHERE o.pubname <> '` + pgPublication + `' AND p.pubgencols <> 's' AND (p.pubupdate OR p.pubdelete)
			AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attgenerated = 's' AND NOT a.attisdropped)
			AND to_regclass(format('%I.%I', o.schemaname, o.tablename))::oid IN (SELECT c.oid UNION SELECT relid::oid FROM pg_partition_tree(c.oid))) AS other,
			EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attgenerated = 'v' AND NOT a.attisdropped) AS virtual
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition`

// pgLogGuard installs the event trigger, on PostgreSQL 18 and later.
var pgLogGuard = []string{
	`CREATE OR REPLACE FUNCTION kestiro_ddl_end() RETURNS event_trigger LANGUAGE plpgsql {DEF} AS $$
	DECLARE v_tab record; v_part record; v_id text; v_def text;
	BEGIN
		IF COALESCE(current_setting('kestiro.saving', true), '') = '1' OR NOT EXISTS (SELECT 1 FROM kestiro_settings WHERE key = 'method' AND value = 'log') THEN RETURN; END IF;
		FOR v_tab IN SELECT u.* FROM (` + pgUnloggable + `) u WHERE (u.virtual OR u.other IS NOT NULL)
			AND EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid = u.rel AND g.tgname = 'kestiro_mark')
		LOOP
			PERFORM set_config('kestiro.saving', '1', true);
			EXECUTE format('ALTER PUBLICATION ` + pgPublication + ` DROP TABLE %s', v_tab.rel::regclass);
			FOR v_part IN SELECT v_tab.rel AS rel UNION SELECT relid::oid FROM pg_partition_tree(v_tab.rel) LOOP
				v_id := {S}.kestiro_identity(v_part.rel);
				EXECUTE format('ALTER TABLE %s REPLICA IDENTITY %s', v_part.rel::regclass, CASE left(v_id, 1) WHEN 'd' THEN 'DEFAULT' WHEN 'n' THEN 'NOTHING' WHEN 'f' THEN 'FULL'
					ELSE 'USING INDEX ' || quote_ident(substr(v_id, 3)) END);
			END LOOP;
			FOR v_part IN SELECT v_tab.rel AS rel UNION SELECT relid::oid FROM pg_partition_tree(v_tab.rel) LOOP
				EXECUTE format('DROP TRIGGER IF EXISTS kestiro_mark ON %s', v_part.rel::regclass);
			END LOOP;
			SELECT regexp_replace(pg_get_triggerdef(g.oid), ' WHEN \(.*\) EXECUTE ', ' EXECUTE ') INTO v_def FROM pg_trigger g WHERE g.tgrelid = v_tab.rel AND g.tgname = 'kestiro_capture';
			EXECUTE format('DROP TRIGGER kestiro_capture ON %s', v_tab.rel::regclass);
			EXECUTE v_def;
			DELETE FROM kestiro_settings WHERE key IN ('identity:' || v_tab.name, 'log_stop');
			INSERT INTO kestiro_settings(key, value) VALUES ('log_stop', v_tab.name || E'\n' || COALESCE(v_tab.other, ''));
			PERFORM set_config('kestiro.saving', '', true);
		END LOOP;
	END $$`,
	`DROP EVENT TRIGGER IF EXISTS kestiro_ddl_end`,
	`CREATE EVENT TRIGGER kestiro_ddl_end ON ddl_command_end WHEN TAG IN ('ALTER TABLE', 'CREATE PUBLICATION', 'ALTER PUBLICATION') EXECUTE FUNCTION kestiro_ddl_end()`,
}

func pgVersion(ctx context.Context, q queryer) (int, error) {
	var v int
	err := q.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&v)
	return v, err
}

// unloggableText says why a table cannot be recorded from the log.
func unloggableText(table, publication string) string {
	if publication != "" {
		return fmt.Sprintf("Table %s has generated columns and is also part of publication %s, which does not publish them; PostgreSQL would then refuse updates to the table. Allow it with: ALTER PUBLICATION %s SET (publish_generated_columns = stored).",
			displayTable(table), publication, quoteIdent(publication))
	}
	return fmt.Sprintf("Table %s has a virtual generated column, and PostgreSQL would refuse updates to such a table while its log is read. Declaring the column STORED makes it possible.", displayTable(table))
}

// pgUnloggableTables says for each recorded table (or only for one) why it
// cannot be recorded from the log.
func pgUnloggableTables(ctx context.Context, q queryer, only string) (names, why []string, err error) {
	if v, err := pgVersion(ctx, q); err != nil || v < 180000 {
		return nil, nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT u.name, COALESCE(u.other, '') FROM (`+pgUnloggable+`) u WHERE (u.virtual OR u.other IS NOT NULL)
		AND (u.name = $1 OR $1 = '' AND EXISTS (SELECT 1 FROM kestiro_tracked k WHERE k.table_name = u.name)) ORDER BY u.name`, only)
	if err != nil {
		return nil, nil, fmt.Errorf("look for generated columns: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name, other string
		if err := rows.Scan(&name, &other); err != nil {
			return nil, nil, err
		}
		names, why = append(names, name+"\n"+other), append(why, unloggableText(name, other))
	}
	return names, why, rows.Err()
}

// leaveLog goes back to triggers when a table turned up that cannot be
// recorded from the log.
func (t *Target) leaveLog(ctx context.Context) error {
	stop, err := getSetting(ctx, t.d, t.DB, "log_stop")
	if err != nil || stop == "" {
		return err
	}
	if err := t.stopLog(ctx, true); err != nil {
		return fmt.Errorf("go back to recording with triggers: %w", err)
	}
	return setSetting(ctx, t.d, t.DB, "log_refused", stop)
}

// refusedNote says why Kestiro went back to triggers by itself.
func (t *Target) refusedNote(ctx context.Context) (string, error) {
	v, err := getSetting(ctx, t.d, t.DB, "log_refused")
	if err != nil || v == "" {
		return "", err
	}
	table, publication, _ := strings.Cut(v, "\n")
	return " Kestiro read PostgreSQL's log before, and went back to triggers by itself. " + unloggableText(table, publication), nil
}
