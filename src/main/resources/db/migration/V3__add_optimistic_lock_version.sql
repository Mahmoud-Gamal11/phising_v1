-- Phase 7: Add optimistic locking version column to prevent lost updates under concurrent
-- background processing and status retrieval on Oracle AI Database 26ai Free.
-- Non-destructive; existing rows default to version = 0.

ALTER TABLE url_analysis_records ADD version INTEGER DEFAULT 0 NOT NULL;
