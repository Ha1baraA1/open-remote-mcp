DO $migration$
BEGIN
    ALTER TABLE tool_call_history
        ADD COLUMN result_json TEXT,
        ADD COLUMN result_bytes BIGINT NOT NULL DEFAULT 0
            CONSTRAINT tool_call_history_result_bytes_chk
            CHECK (result_bytes >= 0);

    INSERT INTO schema_migrations (version, migration, applied_at)
    VALUES (3, 'sync_call_result', (extract(epoch FROM clock_timestamp()) * 1000000000)::bigint);
END
$migration$;
