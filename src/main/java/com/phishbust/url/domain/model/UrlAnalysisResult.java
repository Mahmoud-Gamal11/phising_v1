package com.phishbust.url.domain.model;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.enums.AnalysisResolution;
import com.phishbust.url.verdict.EvidenceItem;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Provider-agnostic domain representation of a URL analysis outcome, including multi-signal
 * verdict explanations, evidence summaries, and policy versioning metadata.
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
        Long retryAfterSeconds,
        String verdictSummary,
        List<String> verdictReasons,
        List<EvidenceItem> evidence,
        String verdictPolicyVersion,
        Instant verdictEvaluatedAt
) {

    public UrlAnalysisResult {
        detectionStats = detectionStats == null ? DetectionStats.empty() : detectionStats;
        signals = signals == null ? List.of() : List.copyOf(signals);
        verdictReasons = verdictReasons == null ? List.of() : List.copyOf(verdictReasons);
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
    }
}
