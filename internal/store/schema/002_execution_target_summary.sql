DO $migration$
BEGIN
    ALTER TABLE tool_call_history
        ADD COLUMN target_summary TEXT NOT NULL DEFAULT ''
            CONSTRAINT tool_call_history_target_summary_bytes_chk
            CHECK (octet_length(target_summary) <= 16384);

    ALTER TABLE tool_jobs
        ADD COLUMN target_summary TEXT NOT NULL DEFAULT ''
            CONSTRAINT tool_jobs_target_summary_bytes_chk
            CHECK (octet_length(target_summary) <= 16384);

    INSERT INTO schema_migrations (version, migration, applied_at)
    VALUES (2, 'execution_target_summary', (extract(epoch FROM clock_timestamp()) * 1000000000)::bigint);
END
$migration$;
