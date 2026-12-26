package com.phishbust.common.enums;

/**
 * Identifies the primary source that produced an analysis result.
 * Designed to be extended as additional analysis modules (e.g., AI, heuristics) are introduced.
 */
public enum AnalysisSource {
    VIRUSTOTAL,
    LEXICAL_ANALYSIS,
    CACHE,
    INTERNAL,
    UNKNOWN
}
