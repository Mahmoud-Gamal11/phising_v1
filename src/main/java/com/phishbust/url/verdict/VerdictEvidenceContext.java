package com.phishbust.url.verdict;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import java.time.Instant;
import java.util.List;

/**
 * Aggregated input context passed to {@link com.phishbust.url.service.VerdictPolicy} containing
 * threat intelligence stats, freshness metadata, lexical signals, and an open list of additional
 * {@link EvidenceItem} contributions for future AI/ML or threat-intelligence providers.
 */
public record VerdictEvidenceContext(
        AnalysisStatus analysisStatus,
        DetectionStats detectionStats,
        Instant providerAnalyzedAt,
        List<SecuritySignal> lexicalSignals,
        boolean lexicalAnalysisEnabled,
        List<EvidenceItem> additionalEvidence,
        Instant evaluatedAt
) {

    public VerdictEvidenceContext {
        detectionStats = detectionStats == null ? DetectionStats.empty() : detectionStats;
        lexicalSignals = lexicalSignals == null ? List.of() : List.copyOf(lexicalSignals);
        additionalEvidence = additionalEvidence == null ? List.of() : List.copyOf(additionalEvidence);
        evaluatedAt = evaluatedAt == null ? Instant.now() : evaluatedAt;
    }
}
