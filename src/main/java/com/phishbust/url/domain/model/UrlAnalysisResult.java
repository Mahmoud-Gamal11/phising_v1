package com.phishbust.url.domain.model;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.enums.AnalysisResolution;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Provider-agnostic domain representation of a URL analysis outcome.
 */
public record UrlAnalysisResult(
        UUID id,
        String originalUrl,
        String normalizedUrl,
        String urlHash,
        AnalysisStatus analysisStatus,
        DecisionStatus decisionStatus,
        RiskLevel riskLevel,
        DetectionStats detectionStats,
        AnalysisSource analysisSource,
        AnalysisResolution resolution,
        List<SecuritySignal> signals,
        Instant createdAt,
        Instant analyzedAt,
        Instant cacheExpiresAt,
        Long retryAfterSeconds
) {

    public UrlAnalysisResult {
        detectionStats = detectionStats == null ? DetectionStats.empty() : detectionStats;
        signals = signals == null ? List.of() : List.copyOf(signals);
    }
}
