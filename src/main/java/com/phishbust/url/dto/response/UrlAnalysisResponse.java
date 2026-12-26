package com.phishbust.url.dto.response;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.enums.AnalysisResolution;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * API response representation of a URL analysis result suitable for browser extension consumption.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record UrlAnalysisResponse(
        UUID analysisId,
        String originalUrl,
        String normalizedUrl,
        AnalysisStatus analysisStatus,
        DecisionStatus decisionStatus,
        RiskLevel riskLevel,
        DetectionStatsResponse detectionStats,
        AnalysisSource analysisSource,
        AnalysisResolution resolution,
        List<SecuritySignalResponse> signals,
        Instant createdAt,
        Instant analyzedAt,
        Instant cacheExpiresAt,
        Long retryAfterSeconds
) {

    public UrlAnalysisResponse {
        signals = signals == null ? List.of() : List.copyOf(signals);
    }
}
