package com.phishbust.url.domain.enums;

/**
 * Describes how a URL analysis response was produced.
 */
public enum AnalysisResolution {
    NEW_ANALYSIS,
    CACHE_HIT,
    PENDING_REUSE,
    FAILED_COOLDOWN,
    RETRIEVED
}
