package com.phishbust.url.verdict;

/**
 * Availability and freshness state of a single security evidence source.
 */
public enum EvidenceAvailability {
    AVAILABLE,
    PENDING,
    FAILED,
    UNAVAILABLE,
    STALE,
    INCOMPLETE
}
