-- Phase 5: Add verdict policy versioning and evaluation metadata columns.
-- Non-destructive, backward-compatible migration for Oracle AI Database 26ai Free.
-- Legacy rows remain NULL for verdict_policy_version and are automatically reevaluated on next access.

ALTER TABLE url_analysis_records ADD verdict_policy_version VARCHAR2(64);
ALTER TABLE url_analysis_records ADD verdict_evaluated_at   TIMESTAMP(6) WITH TIME ZONE;
ALTER TABLE url_analysis_records ADD verdict_summary        VARCHAR2(512);
