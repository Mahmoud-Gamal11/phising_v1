package com.phishbust.url.dto.response;

/**
 * API response representation of security engine detection statistics.
 */
public record DetectionStatsResponse(
        int maliciousCount,
        int suspiciousCount,
        int harmlessCount,
        int undetectedCount,
        int timeoutCount,
        int totalEngines
) {
}
