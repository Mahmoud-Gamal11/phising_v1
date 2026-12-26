package com.phishbust.integration.threatintel;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.url.domain.model.DetectionStats;
import java.time.Instant;
import java.util.Objects;

/**
 * Provider-agnostic result of retrieving a threat intelligence analysis or URL report.
 * Keeps raw detection statistics separate from PhishBust's internal verdict policy.
 */
public record ThreatIntelligenceResult(
        AnalysisSource source,
        String providerAnalysisId,
        AnalysisStatus status,
        DetectionStats detectionStats,
        Instant analyzedAt
) {

    public ThreatIntelligenceResult {
        Objects.requireNonNull(source, "source must not be null");
        Objects.requireNonNull(status, "status must not be null");
        detectionStats = detectionStats == null ? DetectionStats.empty() : detectionStats;
    }

    public boolean isCompleted() {
        return status == AnalysisStatus.COMPLETED;
    }

    public boolean isInProgress() {
        return status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING;
    }
}
