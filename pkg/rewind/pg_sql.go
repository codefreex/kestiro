// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import "strings"

// The objects Kestiro installs in a PostgreSQL database. {S} is the quoted
// schema they live in.
//
// Every function runs with the rights of the person who installed it
// (SECURITY DEFINER) and with a fixed search path, so an application role
// needs no rights on Kestiro's tables and may use any search path of its
// own. The value settings (TimeZone and friends) are fixed too: a row image
// must not depend on how the application's connection prints values.

// pgTables creates the tables; each statement is safe to run again.
var pgTables = []string{
	`CREATE TABLE IF NOT EXISTS kestiro_changes(
		id bigserial PRIMARY KEY, table_name text NOT NULL, op text NOT NULL, pk jsonb NOT NULL,
		before_image jsonb, after_image jsonb, txid bigint, session_id text, actor text NOT NULL,
		committed_at timestamptz NOT NULL DEFAULT clock_timestamp())`,
	`ALTER TABLE kestiro_changes ADD COLUMN IF NOT EXISTS first_in_tx boolean`,
	`CREATE INDEX IF NOT EXISTS kestiro_changes_session ON kestiro_changes(session_id, id)`,
	`CREATE INDEX IF NOT EXISTS kestiro_changes_table ON kestiro_changes(table_name, id)`,
	`CREATE INDEX IF NOT EXISTS kestiro_changes_time ON kestiro_changes(committed_at)`,
	`CREATE TABLE IF NOT EXISTS kestiro_settings(key text PRIMARY KEY, value text NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS kestiro_tracked(table_name text PRIMARY KEY, pk_cols text NOT NULL, columns_sig text NOT NULL, installed_at text NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS kestiro_ddl_events(id bigserial PRIMARY KEY, tag text NOT NULL, statement text,
		session_id text, actor text, held boolean NOT NULL DEFAULT false, approval_code text,
		at timestamptz NOT NULL DEFAULT clock_timestamp())`,
	`CREATE TABLE IF NOT EXISTS kestiro_ddl_approvals(code text PRIMARY KEY, approved_by text NOT NULL, expires_at timestamptz NOT NULL, used_at timestamptz)`,
	`CREATE TABLE IF NOT EXISTS kestiro_recoveries(id text PRIMARY KEY, sessions text NOT NULL, status text NOT NULL,
		digest text NOT NULL, plan text NOT NULL, approved_by text, approval_ref text, created_at text NOT NULL,
		applied_at text, undone_at text, reasons text, checksum text, proposal text)`,
	`CREATE TABLE IF NOT EXISTS kestiro_snapshots(recovery_id text NOT NULL, seq integer NOT NULL, table_name text NOT NULL,
		key_json text NOT NULL, row_json text, PRIMARY KEY(recovery_id, seq))`,
	`ALTER TABLE kestiro_snapshots ADD COLUMN IF NOT EXISTS after_json text`,
	`ALTER TABLE kestiro_recoveries ADD COLUMN IF NOT EXISTS notes text`,
	`ALTER TABLE kestiro_recoveries ADD COLUMN IF NOT EXISTS covers text`,
	// One row per table saved before a schema change, a large truncate or a
	// recovery that changes the table's definition. copy_table holds the
	// rows; definition holds everything needed to create the table again.
	`CREATE TABLE IF NOT EXISTS kestiro_saved(id bigserial PRIMARY KEY, reason text NOT NULL, event_id bigint, recovery_id text,
		table_name text NOT NULL, tag text NOT NULL, session_id text, actor text, definition jsonb, copy_table text,
		saved_rows bigint, last_change bigint NOT NULL DEFAULT 0, at timestamptz NOT NULL DEFAULT clock_timestamp(), after_state text)`,
	`CREATE INDEX IF NOT EXISTS kestiro_saved_session ON kestiro_saved(session_id, id)`,
	`ALTER TABLE kestiro_saved ADD COLUMN IF NOT EXISTS txid bigint DEFAULT txid_current()`,
	// Which connection and transaction made an entry, so that the Guard
	// database proxy can say whose it is (attribute.go).
	`ALTER TABLE kestiro_changes ADD COLUMN IF NOT EXISTS conn bigint`,
	`ALTER TABLE kestiro_changes ALTER COLUMN conn SET DEFAULT pg_backend_pid()`,
	`ALTER TABLE kestiro_ddl_events ADD COLUMN IF NOT EXISTS conn bigint, ADD COLUMN IF NOT EXISTS txid bigint`,
	`ALTER TABLE kestiro_ddl_events ALTER COLUMN conn SET DEFAULT pg_backend_pid(), ALTER COLUMN txid SET DEFAULT txid_current()`,
	`ALTER TABLE kestiro_saved ADD COLUMN IF NOT EXISTS conn bigint`,
	`ALTER TABLE kestiro_saved ALTER COLUMN conn SET DEFAULT pg_backend_pid()`,
	`INSERT INTO kestiro_settings(key, value) VALUES ('attribution', '') ON CONFLICT (key) DO NOTHING`,
}

// pgFuncs creates the functions and the stamp trigger.
var pgFuncs = []string{
	`CREATE OR REPLACE FUNCTION kestiro_session() RETURNS text LANGUAGE sql STABLE AS $$
		SELECT NULLIF(current_setting('kestiro.session_id', true), '') $$`,
	// The actor "system" (Kestiro's own work, which is never held) counts
	// only for a login that belongs to the role that installed Kestiro.
	`CREATE OR REPLACE FUNCTION kestiro_actor() RETURNS text LANGUAGE sql STABLE AS $$
		SELECT CASE WHEN COALESCE(current_setting('kestiro.actor', true), '') = 'system' THEN
				CASE WHEN pg_has_role(session_user, (SELECT relowner FROM pg_class WHERE oid = '{S}.kestiro_changes'::regclass), 'MEMBER') THEN 'system' ELSE 'agent' END
			ELSE COALESCE(NULLIF(current_setting('kestiro.actor', true), ''),
				CASE WHEN COALESCE(current_setting('kestiro.session_id', true), '') = '' THEN 'human' ELSE 'agent' END) END $$`,
	// kestiro_tag marks the open transaction as the work of an agent
	// session. The logical message carries the mark into the write-ahead
	// log, for databases whose history is read from there.
	`CREATE OR REPLACE FUNCTION kestiro_tag(p_session text, p_actor text DEFAULT 'agent') RETURNS void LANGUAGE plpgsql AS $$
	BEGIN
		PERFORM set_config('kestiro.session_id', COALESCE(p_session, ''), true), set_config('kestiro.actor', COALESCE(p_actor, ''), true);
		IF NOT pg_is_in_recovery() THEN
			PERFORM pg_logical_emit_message(true, 'kestiro', json_build_object('session', p_session, 'actor', p_actor)::text);
		END IF;
	END $$`,
	// kestiro_log leaves a note in the log for databases whose history is
	// read from there; elsewhere it does nothing.
	`CREATE OR REPLACE FUNCTION kestiro_log(p_note jsonb) RETURNS void LANGUAGE plpgsql {DEF} AS $$
	BEGIN
		IF EXISTS (SELECT 1 FROM kestiro_settings WHERE key = 'method' AND value = 'log') THEN
			PERFORM pg_logical_emit_message(true, 'kestiro', p_note::text);
		END IF;
	END $$`,
	// kestiro_mark runs before each statement of a connection that carries a
	// session (or did, earlier in this transaction) and writes the session
	// into the log once. Kestiro's own work is recorded by triggers.
	`CREATE OR REPLACE FUNCTION kestiro_mark() RETURNS trigger LANGUAGE plpgsql {DEF} AS $$
	DECLARE v jsonb := jsonb_build_object('session', {S}.kestiro_session(), 'actor', {S}.kestiro_actor(), 'recorded', COALESCE(current_setting('kestiro.actor', true), '') = 'system');
		v_mark text := txid_current() || v::text;
	BEGIN
		IF COALESCE(current_setting('kestiro.marked', true), '') <> v_mark THEN
			PERFORM set_config('kestiro.marked', v_mark, true), pg_logical_emit_message(true, 'kestiro', v::text);
		END IF;
		RETURN NULL;
	END $$`,
	// kestiro_identity is how a table's rows are identified in the log, as
	// the customer set it. Recording from the log changes it to the whole
	// row, which is not part of the customer's definition.
	`CREATE OR REPLACE FUNCTION kestiro_identity(p_rel oid) RETURNS text LANGUAGE sql STABLE {DEF} AS $$
		SELECT COALESCE(CASE WHEN c.relreplident = 'f' AND EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = c.oid AND tgname = 'kestiro_mark') THEN
				(SELECT CASE WHEN s.value LIKE 'i:%' AND r.oid <> c.oid THEN 'd:' ELSE s.value END FROM pg_class r JOIN pg_namespace n ON n.oid = r.relnamespace
					JOIN {S}.kestiro_settings s ON s.key = 'identity:' || n.nspname || '.' || r.relname WHERE r.oid = COALESCE(pg_partition_root(c.oid)::oid, c.oid)) END,
			c.relreplident::text || ':' || COALESCE((SELECT ic.relname FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid WHERE i.indrelid = c.oid AND i.indisreplident AND c.relreplident = 'i'), ''))
		FROM pg_class c WHERE c.oid = p_rel $$`,
	// kestiro_hold_check raises KS001 when a held statement has no unused,
	// unexpired approval. An approval covers the whole transaction. The
	// Guard database proxy asks its own approvers before it lets a schema
	// change through and says so with kestiro.approved, so a person is not
	// asked twice.
	`CREATE OR REPLACE FUNCTION kestiro_hold_check(p_tag text) RETURNS text LANGUAGE plpgsql {DEF} AS $$
	DECLARE v_mode text; v_code text; v_act text := {S}.kestiro_actor(); v_n int;
	BEGIN
		IF v_act = 'system' THEN RETURN NULL; END IF;
		IF COALESCE(current_setting('kestiro.approved', true), '') <> '' THEN RETURN left(current_setting('kestiro.approved', true), 64); END IF;
		SELECT value INTO v_mode FROM kestiro_settings WHERE key = 'hold_schema_changes';
		v_mode := COALESCE(v_mode, 'agents');
		IF v_mode = 'off' OR (v_mode = 'agents' AND v_act <> 'agent') THEN RETURN NULL; END IF;
		v_code := 'KST-H-' || upper(substr(encode(sha256(convert_to(p_tag || '|' || COALESCE(current_query(), '') || '|' || COALESCE({S}.kestiro_session(), ''), getdatabaseencoding())), 'hex'), 1, 10));
		IF COALESCE(current_setting('kestiro.hold_ok', true), '') = v_code THEN RETURN v_code; END IF;
		UPDATE kestiro_ddl_approvals a SET used_at = clock_timestamp()
			WHERE a.code = v_code AND a.used_at IS NULL AND a.expires_at > clock_timestamp();
		GET DIAGNOSTICS v_n = ROW_COUNT;
		IF v_n = 0 THEN
			RAISE EXCEPTION 'Kestiro is holding this % for approval (hold %).', p_tag, v_code
				USING ERRCODE = 'KS001',
				HINT = 'A person can allow it once with: kestiro recover held approve ' || v_code;
		END IF;
		PERFORM set_config('kestiro.hold_ok', v_code, true);
		RETURN v_code;
	END $$`,
	// kestiro_table_def describes a table completely: columns, keys,
	// indexes, triggers, policies, grants, sequences, partitions, foreign
	// keys that point at it and views built on it. With only pg_catalog on
	// the path every name comes out schema-qualified.
	`CREATE OR REPLACE FUNCTION kestiro_table_def(p_rel regclass) RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
	DECLARE d jsonb; v_seqs jsonb := '[]'::jsonb; r record; v_last numeric; v_called boolean;
	BEGIN
		SELECT jsonb_build_object(
			'oid', c.oid::bigint, 'schema', n.nspname, 'name', c.relname, 'kind', c.relkind, 'unlogged', c.relpersistence = 'u',
			'owner', pg_get_userbyid(c.relowner), 'options', to_jsonb(c.reloptions), 'comment', obj_description(c.oid, 'pg_class'),
			'rls', c.relrowsecurity, 'force_rls', c.relforcerowsecurity,
			'replica_identity', split_part({S}.kestiro_identity(c.oid), ':', 1),
			'replica_index', substr({S}.kestiro_identity(c.oid), 3),
			'partition_key', CASE WHEN c.relkind = 'p' THEN pg_get_partkeydef(c.oid) END,
			'partition_of', (SELECT i.inhparent::regclass::text FROM pg_inherits i WHERE i.inhrelid = c.oid AND c.relispartition),
			'partition_bound', CASE WHEN c.relispartition THEN pg_get_expr(c.relpartbound, c.oid) END,
			'partitions', COALESCE((SELECT jsonb_agg(jsonb_build_object('name', ch.oid::regclass::text, 'bound', pg_get_expr(ch.relpartbound, ch.oid),
					'key', CASE WHEN ch.relkind = 'p' THEN pg_get_partkeydef(ch.oid) END, 'parent', i.inhparent::regclass::text) ORDER BY t.level, ch.oid)
				FROM pg_partition_tree(c.oid) t JOIN pg_class ch ON ch.oid = t.relid JOIN pg_inherits i ON i.inhrelid = ch.oid WHERE t.level > 0), '[]'::jsonb),
			'inherited', EXISTS (SELECT 1 FROM pg_inherits i JOIN pg_class ch ON ch.oid = i.inhrelid WHERE NOT ch.relispartition AND (i.inhparent = c.oid OR i.inhrelid = c.oid)),
			'columns', (SELECT jsonb_agg(jsonb_build_object('name', a.attname, 'num', a.attnum, 'type', format_type(a.atttypid, a.atttypmod),
					'not_null', a.attnotnull, 'default', CASE WHEN a.attgenerated = '' THEN pg_get_expr(ad.adbin, ad.adrelid) END,
					'generated', a.attgenerated, 'expr', CASE WHEN a.attgenerated <> '' THEN pg_get_expr(ad.adbin, ad.adrelid) END,
					'identity', a.attidentity, 'comment', col_description(a.attrelid, a.attnum),
					'collation', CASE WHEN a.attcollation <> ty.typcollation AND a.attcollation <> 0 THEN
						(SELECT quote_ident(cn.nspname) || '.' || quote_ident(co.collname) FROM pg_collation co JOIN pg_namespace cn ON cn.oid = co.collnamespace WHERE co.oid = a.attcollation) END,
					'acl', a.attacl::text) ORDER BY a.attnum)
				FROM pg_attribute a JOIN pg_type ty ON ty.oid = a.atttypid LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
				WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped),
			'constraints', COALESCE((SELECT jsonb_agg(jsonb_build_object('name', k.conname, 'kind', k.contype, 'def', pg_get_constraintdef(k.oid),
					'cols', (SELECT jsonb_agg(ka.attname ORDER BY u.o) FROM unnest(k.conkey) WITH ORDINALITY u(n, o) JOIN pg_attribute ka ON ka.attrelid = k.conrelid AND ka.attnum = u.n),
					'ref_table', (SELECT fn.nspname || '.' || fc.relname FROM pg_class fc JOIN pg_namespace fn ON fn.oid = fc.relnamespace WHERE fc.oid = k.confrelid),
					'ref_cols', (SELECT jsonb_agg(ka.attname ORDER BY u.o) FROM unnest(k.confkey) WITH ORDINALITY u(n, o) JOIN pg_attribute ka ON ka.attrelid = k.confrelid AND ka.attnum = u.n),
					'comment', obj_description(k.oid, 'pg_constraint')) ORDER BY array_position(ARRAY['p','u','x','c','f']::text[], k.contype::text), k.conname)
				FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype IN ('p','u','x','c','f') AND k.conparentid = 0), '[]'::jsonb),
			'indexes', COALESCE((SELECT jsonb_agg(jsonb_build_object('name', ic.relname, 'def', pg_get_indexdef(i.indexrelid),
					'cols', CASE WHEN i.indisunique AND i.indpred IS NULL AND i.indexprs IS NULL THEN
						(SELECT jsonb_agg(ka.attname ORDER BY u.o) FROM unnest(i.indkey::int2[]) WITH ORDINALITY u(n, o) JOIN pg_attribute ka ON ka.attrelid = i.indrelid AND ka.attnum = u.n WHERE u.o <= i.indnkeyatts) END) ORDER BY ic.relname)
				FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid
				WHERE i.indrelid = c.oid AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid AND k.contype IN ('p','u','x'))
				AND NOT EXISTS (SELECT 1 FROM pg_inherits h WHERE h.inhrelid = i.indexrelid)), '[]'::jsonb),
			'triggers', COALESCE((SELECT jsonb_agg(jsonb_build_object('name', g.tgname, 'def', pg_get_triggerdef(g.oid), 'enabled', g.tgenabled) ORDER BY g.tgname)
				FROM pg_trigger g WHERE g.tgrelid = c.oid AND NOT g.tgisinternal AND g.tgparentid = 0 AND g.tgname NOT LIKE 'kestiro\_%'), '[]'::jsonb),
			'policies', COALESCE((SELECT jsonb_agg(jsonb_build_object('name', p.polname, 'permissive', p.polpermissive, 'cmd', p.polcmd,
					'roles', (SELECT jsonb_agg(CASE WHEN x = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(x)) END) FROM unnest(p.polroles) x),
					'using', pg_get_expr(p.polqual, p.polrelid), 'check', pg_get_expr(p.polwithcheck, p.polrelid)) ORDER BY p.polname)
				FROM pg_policy p WHERE p.polrelid = c.oid), '[]'::jsonb),
			'grants', COALESCE((SELECT jsonb_agg(jsonb_build_object('to', CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(g.grantee)) END,
					'privilege', g.privilege_type, 'grantable', g.is_grantable) ORDER BY g.grantee, g.privilege_type)
				FROM aclexplode(c.relacl) g), '[]'::jsonb),
			'inbound', COALESCE((SELECT jsonb_agg(jsonb_build_object('table', k.conrelid::regclass::text, 'name', k.conname, 'def', pg_get_constraintdef(k.oid)) ORDER BY k.conrelid::regclass::text, k.conname)
				FROM pg_constraint k WHERE k.confrelid = c.oid AND k.contype = 'f' AND k.conrelid <> c.oid AND k.conparentid = 0), '[]'::jsonb),
			'views', COALESCE((WITH RECURSIVE v(oid, depth) AS (
					SELECT w.ev_class, 1 FROM pg_depend x JOIN pg_rewrite w ON w.oid = x.objid
						WHERE x.classid = 'pg_rewrite'::regclass AND x.refclassid = 'pg_class'::regclass AND x.refobjid = c.oid AND w.ev_class <> c.oid
					UNION
					SELECT w.ev_class, v.depth + 1 FROM v JOIN pg_depend x ON x.refobjid = v.oid AND x.refclassid = 'pg_class'::regclass AND x.classid = 'pg_rewrite'::regclass
						JOIN pg_rewrite w ON w.oid = x.objid WHERE w.ev_class <> v.oid AND v.depth < 20)
				SELECT jsonb_agg(jsonb_build_object('name', vc.oid::regclass::text, 'materialized', vc.relkind = 'm', 'def', pg_get_viewdef(vc.oid),
					'owner', pg_get_userbyid(vc.relowner), 'options', to_jsonb(vc.reloptions), 'comment', obj_description(vc.oid, 'pg_class'),
					'indexes', (SELECT jsonb_agg(pg_get_indexdef(vi.indexrelid)) FROM pg_index vi WHERE vi.indrelid = vc.oid),
					'grants', (SELECT jsonb_agg(jsonb_build_object('to', CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(g.grantee)) END,
						'privilege', g.privilege_type, 'grantable', g.is_grantable)) FROM aclexplode(vc.relacl) g)) ORDER BY m.depth, vc.oid)
				FROM (SELECT oid, max(depth) AS depth FROM v GROUP BY oid) m JOIN pg_class vc ON vc.oid = m.oid WHERE vc.relkind IN ('v','m')), '[]'::jsonb)
			) INTO d
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = p_rel;
		FOR r IN SELECT a.attname, a.attidentity, s.seqrelid, s.seqstart, s.seqincrement, s.seqmax, s.seqmin, s.seqcache, s.seqcycle, format_type(s.seqtypid, NULL) AS typ
			FROM pg_attribute a JOIN pg_depend x ON x.refobjid = a.attrelid AND x.refobjsubid = a.attnum AND x.refclassid = 'pg_class'::regclass AND x.classid = 'pg_class'::regclass AND x.deptype IN ('a','i')
			JOIN pg_sequence s ON s.seqrelid = x.objid WHERE a.attrelid = p_rel ORDER BY a.attnum
		LOOP
			EXECUTE format('SELECT last_value, is_called FROM %s', r.seqrelid::regclass) INTO v_last, v_called;
			v_seqs := v_seqs || jsonb_build_object('column', r.attname, 'name', r.seqrelid::regclass::text, 'identity', r.attidentity <> '',
				'type', r.typ, 'start', r.seqstart, 'increment', r.seqincrement, 'max', r.seqmax, 'min', r.seqmin, 'cache', r.seqcache, 'cycle', r.seqcycle,
				'last', v_last, 'called', v_called);
		END LOOP;
		RETURN d || jsonb_build_object('sequences', v_seqs);
	END $$`,
	// kestiro_save_table keeps a table's definition and, when p_rows is set,
	// a copy of every row, before something changes or removes the table.
	`CREATE OR REPLACE FUNCTION kestiro_save_table(p_rel regclass, p_reason text, p_tag text, p_event bigint, p_recovery text, p_rows boolean) RETURNS bigint LANGUAGE plpgsql {DEF} AS $$
	DECLARE v_id bigint; v_name text; v_kind "char"; v_copy text; v_n bigint; v_only text := ''; v_key text; v_prev text := COALESCE(current_setting('kestiro.saving', true), '');
	BEGIN
		SELECT n.nspname || '.' || c.relname, c.relkind INTO v_name, v_kind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = p_rel;
		INSERT INTO kestiro_saved(reason, event_id, recovery_id, table_name, tag, session_id, actor, definition, last_change)
			VALUES (p_reason, p_event, p_recovery, v_name, p_tag, {S}.kestiro_session(), {S}.kestiro_actor(), {S}.kestiro_table_def(p_rel),
				(SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM kestiro_changes_id_seq)) RETURNING id INTO v_id;
		IF p_rows THEN
			v_copy := 'kestiro_saved_' || v_id;
			IF v_kind = 'r' THEN v_only := 'ONLY '; END IF;
			PERFORM set_config('kestiro.saving', '1', true);
			EXECUTE format('CREATE TABLE {S}.%I WITH (autovacuum_enabled = false) AS SELECT * FROM %s%s', v_copy, v_only, p_rel);
			GET DIAGNOSTICS v_n = ROW_COUNT;
			EXECUTE format('REVOKE ALL ON {S}.%I FROM PUBLIC', v_copy);
			SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY u.o) INTO v_key FROM pg_index i, unnest(i.indkey::int2[]) WITH ORDINALITY u(n, o), pg_attribute a
				WHERE i.indrelid = p_rel AND i.indisprimary AND a.attrelid = i.indrelid AND a.attnum = u.n;
			IF v_key IS NOT NULL THEN EXECUTE format('CREATE INDEX ON {S}.%I (%s)', v_copy, v_key); END IF;
			EXECUTE format('ANALYZE {S}.%I', v_copy);
			PERFORM set_config('kestiro.saving', v_prev, true);
			UPDATE kestiro_saved SET copy_table = v_copy, saved_rows = v_n WHERE id = v_id;
		END IF;
		PERFORM {S}.kestiro_log(jsonb_build_object('saved', v_id));
		RETURN v_id;
	END $$`,
	`CREATE OR REPLACE FUNCTION kestiro_capture() RETURNS trigger LANGUAGE plpgsql {DEF} AS $$
	DECLARE b jsonb; a jsonb; src jsonb; k jsonb := '{}'::jsonb; i int; keyexpr text := ''; v_from bigint;
		v_code text; v_ev bigint; v_n bigint; v_tx bigint := txid_current(); v_first boolean;
	BEGIN
		IF TG_OP = 'TRUNCATE' THEN
			-- Emptying a partitioned table fires this for each partition too.
			IF (SELECT relispartition FROM pg_class WHERE oid = TG_RELID) AND COALESCE(current_setting('kestiro.emptied', true), '') =
				v_tx || ':' || pg_partition_root(TG_RELID)::oid || ':' || (SELECT last_value FROM kestiro_changes_id_seq) THEN RETURN NULL; END IF;
			v_code := {S}.kestiro_hold_check('TRUNCATE');
			INSERT INTO kestiro_ddl_events(tag, statement, session_id, actor, held, approval_code)
				VALUES ('TRUNCATE', left(current_query(), 2000), {S}.kestiro_session(), {S}.kestiro_actor(), v_code IS NOT NULL, v_code) RETURNING id INTO v_ev;
			-- Up to a limit each row is recorded on its own, so later edits can
			-- be merged row by row; a bigger table is copied whole, which is
			-- many times faster.
			EXECUTE format('SELECT count(*) FROM (SELECT 1 FROM %I.%I LIMIT %s) x', TG_TABLE_SCHEMA, TG_TABLE_NAME, {LIMIT} + 1) INTO v_n;
			PERFORM {S}.kestiro_save_table(TG_RELID, 'schema_change', 'TRUNCATE', v_ev, NULL, v_n > {LIMIT});
			IF v_n > {LIMIT} THEN
				PERFORM set_config('kestiro.emptied', v_tx || ':' || TG_RELID::oid || ':' || (SELECT last_value FROM kestiro_changes_id_seq), true);
				RETURN NULL;
			END IF;
			FOR i IN 1 .. TG_NARGS - 1 LOOP
				IF i > 1 THEN keyexpr := keyexpr || ', '; END IF;
				keyexpr := keyexpr || quote_literal(TG_ARGV[i]) || ', t.' || quote_ident(TG_ARGV[i]);
			END LOOP;
			SELECT CASE WHEN is_called THEN last_value ELSE 0 END INTO v_from FROM kestiro_changes_id_seq;
			EXECUTE format('INSERT INTO kestiro_changes(table_name, op, pk, before_image, after_image, txid, session_id, actor)
				SELECT %L, ''delete'', jsonb_build_object(%s), to_jsonb(t), NULL, %s, {S}.kestiro_session(), {S}.kestiro_actor()
				FROM %I.%I AS t', TG_ARGV[0], keyexpr, v_tx, TG_TABLE_SCHEMA, TG_TABLE_NAME);
			PERFORM {S}.kestiro_log(jsonb_build_object('rows', jsonb_build_array(v_from + 1, (SELECT last_value FROM kestiro_changes_id_seq))));
			PERFORM set_config('kestiro.emptied', v_tx || ':' || TG_RELID::oid || ':' || (SELECT last_value FROM kestiro_changes_id_seq), true);
			RETURN NULL;
		END IF;
		IF TG_OP <> 'INSERT' THEN b := to_jsonb(OLD); END IF;
		IF TG_OP <> 'DELETE' THEN a := to_jsonb(NEW); END IF;
		IF TG_OP = 'UPDATE' AND a = b THEN RETURN NULL; END IF;
		src := COALESCE(b, a);
		FOR i IN 1 .. TG_NARGS - 1 LOOP
			k := k || jsonb_build_object(TG_ARGV[i], src -> TG_ARGV[i]);
		END LOOP;
		v_first := COALESCE(current_setting('kestiro.seen_tx', true), '') <> v_tx::text;
		IF v_first THEN PERFORM set_config('kestiro.seen_tx', v_tx::text, true); END IF;
		INSERT INTO kestiro_changes(table_name, op, pk, before_image, after_image, txid, session_id, actor, first_in_tx)
			VALUES (TG_ARGV[0], lower(TG_OP), k, b, a, v_tx, {S}.kestiro_session(), {S}.kestiro_actor(), v_first);
		RETURN NULL;
	END $$`,
	// Stamp the real commit time: deferred constraint triggers run at
	// commit. Only the first change of a transaction queues it, and a very
	// large transaction keeps the time each row was written.
	`CREATE OR REPLACE FUNCTION kestiro_stamp() RETURNS trigger LANGUAGE plpgsql {DEF} AS $$
	BEGIN
		IF (SELECT last_value FROM kestiro_changes_id_seq) - NEW.id < 20000 THEN
			UPDATE kestiro_changes SET committed_at = clock_timestamp() WHERE id >= NEW.id AND txid = NEW.txid;
		END IF;
		RETURN NULL;
	END $$`,
	`DROP TRIGGER IF EXISTS kestiro_stamp ON kestiro_changes`,
	`CREATE CONSTRAINT TRIGGER kestiro_stamp AFTER INSERT ON kestiro_changes DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW WHEN (NEW.first_in_tx) EXECUTE FUNCTION kestiro_stamp()`,
	// kestiro_schema_change records a schema change that is about to run and
	// saves every table it touches.
	`CREATE OR REPLACE FUNCTION kestiro_schema_change(p_tag text, p_query text, p_code text, p_own name) RETURNS void LANGUAGE plpgsql {DEF} AS $$
	DECLARE q text := lower(COALESCE(p_query, '')); v_first text; r record; v_ev bigint; v_rows boolean; v_found int := 0; words text[]; names text[];
	BEGIN
		words := regexp_split_to_array(q, '[]\s"''().,;:=<>+*/%&|!?@#[{}~^\\-]+');
		IF p_tag IN ('DROP SCHEMA', 'DROP OWNED') AND {SL} = ANY(words) AND {S}.kestiro_actor() = 'agent' THEN
			RAISE EXCEPTION 'Kestiro keeps its change history in schema %, so an agent cannot drop it.', {SL}
				USING ERRCODE = 'KS002', HINT = 'Drop the tables one by one, or run this yourself after kestiro recover capture --stop.';
		END IF;
		INSERT INTO kestiro_ddl_events(tag, statement, session_id, actor, held, approval_code)
			VALUES (p_tag, left(p_query, 100000), {S}.kestiro_session(), {S}.kestiro_actor(), p_code IS NOT NULL, p_code) RETURNING id INTO v_ev;
		IF p_tag NOT IN ('DROP TABLE', 'DROP SCHEMA', 'ALTER TABLE', 'DROP INDEX', 'CREATE INDEX', 'DROP TRIGGER', 'CREATE TRIGGER', 'DROP POLICY', 'CREATE POLICY', 'ALTER POLICY', 'TRUNCATE') THEN RETURN; END IF;
		-- Rows are copied only when the statement can lose values: a dropped
		-- table, a dropped column or a changed type.
		v_rows := p_tag IN ('DROP TABLE', 'DROP SCHEMA', 'TRUNCATE')
			OR (p_tag = 'ALTER TABLE' AND (q ~ '\mtype\M' OR q ~ '\musing\M' OR q ~ '/\*|--' OR q ~ '\mdrop\s+(?!constraint\M|default\M|not\s+null|expression\M|identity\M)'));
		-- ALTER TABLE names its table right after the words ALTER TABLE; the
		-- rest of the statement is full of column names.
		IF p_tag = 'ALTER TABLE' THEN
			SELECT array_agg(regexp_replace(m[1], '^.*\.\s*|"', '', 'g')) INTO names
				FROM regexp_matches(q, 'alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:"[^"]+"|[^\s";,(.]+)(?:\s*\.\s*(?:"[^"]+"|[^\s";,(.]+))?)', 'g') m;
		END IF;
		names := COALESCE(names, words);
		IF p_tag = 'TRUNCATE' AND 'cascade' = ANY(words) THEN
			-- The tables that refer to the named ones are emptied too.
			SELECT names || array_agg(lower(c.relname)) INTO names FROM (WITH RECURSIVE k(oid) AS (
				SELECT o.oid FROM pg_class o WHERE o.relkind IN ('r','p') AND lower(o.relname) = ANY(names)
				UNION SELECT f.conrelid FROM k JOIN pg_constraint f ON f.confrelid = k.oid AND f.contype = 'f') SELECT oid FROM k) k JOIN pg_class c ON c.oid = k.oid;
		END IF;
		FOR r IN SELECT c.oid, c.relkind, n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relkind IN ('r','p') AND c.relpersistence <> 't' AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
			AND c.relname NOT LIKE 'kestiro\_%'
			AND (((lower(c.relname) = ANY(names) OR (c.relname ~ '[^A-Za-z0-9_$]' AND strpos(q, lower(c.relname)) > 0))
					-- The same name in several schemas: the one the statement names.
					AND (lower(n.nspname) = ANY(words) OR NOT EXISTS (SELECT 1 FROM pg_class o JOIN pg_namespace m ON m.oid = o.relnamespace
						WHERE o.relname = c.relname AND o.relkind IN ('r','p') AND o.oid <> c.oid AND lower(m.nspname) = ANY(words))))
				OR (p_tag = 'DROP SCHEMA' AND lower(n.nspname) = ANY(words) AND NOT c.relispartition)
				OR (p_tag = 'DROP INDEX' AND EXISTS (SELECT 1 FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid WHERE i.indrelid = c.oid AND lower(ic.relname) = ANY(words))))
			-- A recorded table saves its own rows when it is emptied.
			AND (p_tag <> 'TRUNCATE' OR NOT EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid = c.oid AND g.tgname = 'kestiro_capture_truncate' AND g.tgenabled <> 'D'))
			-- Asked from outside, only tables the caller may change.
			AND (p_own IS NULL OR pg_has_role(p_own, c.relowner, 'MEMBER') OR has_table_privilege(p_own, c.oid, 'TRUNCATE'))
			ORDER BY n.nspname, c.relname
		LOOP
			v_found := v_found + 1;
			IF v_rows THEN
				-- Nobody may change the table between the copy and the statement.
				EXECUTE format('LOCK TABLE %I.%I IN ACCESS EXCLUSIVE MODE', r.nspname, r.relname);
			END IF;
			PERFORM {S}.kestiro_save_table(r.oid, 'schema_change', p_tag, v_ev, NULL, v_rows);
		END LOOP;
		IF v_found = 0 AND p_tag = 'TRUNCATE' THEN
			-- Every table named records this itself, as its own event.
			DELETE FROM kestiro_ddl_events WHERE id = v_ev;
		END IF;
		v_first := substring(q from '[a-z]+');
		IF v_found = 0 AND v_rows AND {S}.kestiro_actor() = 'agent' AND v_first IN ('do', 'call', 'select', 'execute') THEN
			RAISE EXCEPTION 'Kestiro cannot tell which table this % changes, so it cannot save it first.', p_tag
				USING ERRCODE = 'KS002', HINT = 'Run the statement on its own, with the table name written out.';
		END IF;
	END $$`,
	// kestiro_before_change is how the Guard database proxy asks for tables
	// to be saved. Where the database does that itself (the event trigger is
	// installed) it does nothing.
	`CREATE OR REPLACE FUNCTION kestiro_before_change(p_tag text, p_query text) RETURNS boolean LANGUAGE plpgsql {DEF} AS $$
	BEGIN
		IF p_tag <> 'TRUNCATE' AND EXISTS (SELECT 1 FROM pg_event_trigger WHERE evtname = 'kestiro_ddl_start' AND evtenabled <> 'D') THEN RETURN false; END IF;
		PERFORM {S}.kestiro_schema_change(p_tag, p_query, NULLIF(COALESCE(current_setting('kestiro.approved', true), ''), ''), session_user);
		RETURN true;
	END $$`,
	`REVOKE ALL ON FUNCTION kestiro_hold_check(text), kestiro_table_def(regclass), kestiro_save_table(regclass, text, text, bigint, text, boolean),
		kestiro_schema_change(text, text, text, name) FROM PUBLIC`,
}

// pgHold installs the event trigger that records, holds and saves before
// schema changes. It needs a superuser (or a managed service's equivalent).
var pgHold = []string{
	`CREATE OR REPLACE FUNCTION kestiro_ddl_start() RETURNS event_trigger LANGUAGE plpgsql {DEF} AS $$
	DECLARE v_code text; q text := lower(COALESCE(current_query(), ''));
	BEGIN
		IF COALESCE(current_setting('kestiro.saving', true), '') = '1' OR {S}.kestiro_actor() = 'system' THEN RETURN; END IF;
		-- Temporary tables are the session's own scratch space. The text is all
		-- the client sent, so only a single statement counts.
		IF tg_tag IN ('CREATE TABLE', 'CREATE TABLE AS', 'CREATE VIEW', 'CREATE SEQUENCE') AND q ~ '^\s*create\s+(local\s+|global\s+)?temp' AND q !~ ';\s*\S' THEN RETURN; END IF;
		v_code := {S}.kestiro_hold_check(tg_tag);
		PERFORM {S}.kestiro_schema_change(tg_tag, current_query(), v_code, NULL);
	END $$`,
	`DROP EVENT TRIGGER IF EXISTS kestiro_ddl_start`,
	`CREATE EVENT TRIGGER kestiro_ddl_start ON ddl_command_start EXECUTE FUNCTION kestiro_ddl_start()`,
}

// truncateRowLimit is how many rows of a truncated table are recorded one
// by one; a bigger table is copied whole.
const truncateRowLimit = 10000

// pgStatement fills in the schema and the options every function shares.
func pgStatement(s, schema string) string {
	def := `SECURITY DEFINER SET search_path = {S}, pg_catalog, pg_temp SET timezone = 'UTC' SET extra_float_digits = 1 SET bytea_output = 'hex' SET intervalstyle = 'postgres'`
	return strings.NewReplacer("{S}", quoteIdent(schema), "{SL}", sqlString(strings.ToLower(schema)), "{LIMIT}", itoa(truncateRowLimit)).Replace(
		strings.ReplaceAll(s, "{DEF}", def))
}
