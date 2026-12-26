package com.phishbust.url.domain.model;

/**
 * Provider-agnostic summary of security engine detection counts for an analyzed URL.
 */
public record DetectionStats(
        int maliciousCount,
        int suspiciousCount,
        int harmlessCount,
        int undetectedCount,
        int timeoutCount,
        int totalEngines
) {

    public static DetectionStats empty() {
        return new DetectionStats(0, 0, 0, 0, 0, 0);
    }
}
