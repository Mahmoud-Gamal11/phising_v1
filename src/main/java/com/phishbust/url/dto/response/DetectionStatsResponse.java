package com.phishbust.url.dto.response;

import io.swagger.v3.oas.annotations.media.Schema;

/**
 * API response representation of security engine detection statistics.
 */
@Schema(description = "Aggregated detection counts from external threat intelligence engines")
public record DetectionStatsResponse(
        @Schema(description = "Number of engines reporting the URL as malicious", example = "0")
        int maliciousCount,
        @Schema(description = "Number of engines reporting the URL as suspicious", example = "0")
        int suspiciousCount,
        @Schema(description = "Number of engines reporting the URL as harmless", example = "68")
        int harmlessCount,
        @Schema(description = "Number of engines returning undetected", example = "5")
        int undetectedCount,
        @Schema(description = "Number of engines that timed out", example = "0")
        int timeoutCount,
        @Schema(description = "Total number of engines evaluated", example = "73")
        int totalEngines
) {
}
