// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

using System.Collections.Generic;

namespace Kestiro.Session
{
    /// <summary>The statements that mark an agent's work. The same in every language: see statements.json.</summary>
    internal static class Statements
    {
        internal static readonly Dictionary<string, string[]> Mark = new Dictionary<string, string[]>
        {
            ["postgresql"] = new[]
            {
                "SELECT set_config('kestiro.outer', CAST(jsonb_build_array(current_setting('kestiro.session_id', true), current_setting('kestiro.actor', true), current_setting('kestiro.outer', true)) AS text), true), set_config('kestiro.actor', 'agent', true), set_config('kestiro.session_id', 'SESSION', true)",
            },
            ["mysql"] = new[]
            {
                "SET @kestiro_outer = CONCAT(COALESCE(@kestiro_session_id, ''), ' ', COALESCE(@kestiro_outer, '')), @kestiro_txn = IF(COALESCE(@kestiro_session_id, '') = '', CONV(LEFT(SHA2(UUID(), 256), 13), 16, 10), @kestiro_txn), @kestiro_actor = 'agent', @kestiro_session_id = 'SESSION'",
            },
            ["sqlite"] = new[]
            {
                "CREATE TEMP TABLE IF NOT EXISTS kestiro_outer(n INTEGER PRIMARY KEY, session_id TEXT, actor TEXT)",
                "INSERT INTO temp.kestiro_outer(session_id, actor) SELECT session_id, actor FROM main.kestiro_session WHERE id = 1",
                "UPDATE main.kestiro_session SET txid = txid + (session_id IS NULL), actor = 'agent', session_id = 'SESSION' WHERE id = 1",
            },
        };

        internal static readonly Dictionary<string, string[]> Clear = new Dictionary<string, string[]>
        {
            ["postgresql"] = new[]
            {
                "SELECT set_config('kestiro.session_id', COALESCE(o->>0, ''), true), set_config('kestiro.actor', COALESCE(o->>1, ''), true), set_config('kestiro.outer', COALESCE(o->>2, ''), true) FROM (SELECT CAST(NULLIF(current_setting('kestiro.outer', true), '') AS jsonb) AS o) AS x",
            },
            ["mysql"] = new[]
            {
                "SET @kestiro_session_id = NULLIF(SUBSTRING_INDEX(COALESCE(@kestiro_outer, ''), ' ', 1), ''), @kestiro_actor = IF(SUBSTRING_INDEX(COALESCE(@kestiro_outer, ''), ' ', 1) = '', NULL, 'agent'), @kestiro_txn = IF(SUBSTRING_INDEX(COALESCE(@kestiro_outer, ''), ' ', 1) = '', NULL, @kestiro_txn), @kestiro_outer = SUBSTRING(COALESCE(@kestiro_outer, ''), LOCATE(' ', COALESCE(@kestiro_outer, '')) + 1)",
            },
            ["sqlite"] = new[]
            {
                "UPDATE main.kestiro_session SET (session_id, actor) = (SELECT session_id, actor FROM temp.kestiro_outer ORDER BY n DESC LIMIT 1) WHERE id = 1",
                "DELETE FROM temp.kestiro_outer WHERE n = (SELECT MAX(n) FROM temp.kestiro_outer)",
            },
        };

        internal static readonly Dictionary<string, string> Recording = new Dictionary<string, string>
        {
            ["postgresql"] = "SELECT COUNT(*) FROM pg_catalog.pg_class WHERE relname = 'kestiro_changes' AND relkind IN ('r', 'p')",
            ["mysql"] = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'kestiro_changes'",
            ["sqlite"] = "SELECT COUNT(*) FROM main.sqlite_master WHERE type = 'table' AND name = 'kestiro_session'",
        };
    }
}
