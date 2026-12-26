-- Initial schema for PhishBust URL analysis records.
-- Target database: Oracle AI Database 26ai Free (compatible with Hibernate ddl-auto=validate).
-- Note: In Oracle DDL, DEFAULT clauses must precede NOT NULL constraints.

CREATE TABLE url_analysis_records (
    id                      VARCHAR2(36)                    NOT NULL,
    original_url            VARCHAR2(2048)                  NOT NULL,
    normalized_url          VARCHAR2(2048)                  NOT NULL,
    url_hash                VARCHAR2(64)                    NOT NULL,
    virustotal_analysis_id  VARCHAR2(255),
    analysis_status         VARCHAR2(32)                    NOT NULL,
    decision_status         VARCHAR2(32),
    risk_level              VARCHAR2(32),
    malicious_count         INTEGER         DEFAULT 0       NOT NULL,
    suspicious_count        INTEGER         DEFAULT 0       NOT NULL,
    harmless_count          INTEGER         DEFAULT 0       NOT NULL,
    undetected_count        INTEGER         DEFAULT 0       NOT NULL,
    timeout_count           INTEGER         DEFAULT 0       NOT NULL,
    total_engines           INTEGER         DEFAULT 0       NOT NULL,
    analysis_source         VARCHAR2(32)                    NOT NULL,
    created_at              TIMESTAMP(6) WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at              TIMESTAMP(6) WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP NOT NULL,
    analyzed_at             TIMESTAMP(6) WITH TIME ZONE,
    cache_expires_at        TIMESTAMP(6) WITH TIME ZONE,

    CONSTRAINT pk_url_analysis_records PRIMARY KEY (id),
    CONSTRAINT chk_url_analysis_records_counts_non_negative CHECK (
        malicious_count >= 0
        AND suspicious_count >= 0
        AND harmless_count >= 0
        AND undetected_count >= 0
        AND timeout_count >= 0
        AND total_engines >= 0
    )
);

-- Fast lookups by normalized URL SHA-256 hash
CREATE INDEX idx_url_analysis_records_url_hash
    ON url_analysis_records (url_hash);

-- Fast active cache and failed-cooldown lookups by hash, status, and expiration window
CREATE INDEX idx_url_analysis_records_hash_status_cache
    ON url_analysis_records (url_hash, analysis_status, cache_expires_at);

-- Fast filtering by processing status (e.g., PENDING / ANALYZING / FAILED)
CREATE INDEX idx_url_analysis_records_status
    ON url_analysis_records (analysis_status);

-- Lookup by external VirusTotal analysis identifier
CREATE INDEX idx_url_analysis_records_vt_analysis_id
    ON url_analysis_records (virustotal_analysis_id);

-- Chronological queries and retention cleanup
CREATE INDEX idx_url_analysis_records_created_at
    ON url_analysis_records (created_at);
