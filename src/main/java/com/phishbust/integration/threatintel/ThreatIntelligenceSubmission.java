package com.phishbust.integration.threatintel;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import java.time.Instant;
import java.util.Objects;

/**
 * Provider-agnostic representation of an asynchronous URL submission response.
 */
public record ThreatIntelligenceSubmission(
        AnalysisSource source,
        String providerAnalysisId,
        AnalysisStatus status,
        Instant submittedAt
) {

    public ThreatIntelligenceSubmission {
        Objects.requireNonNull(source, "source must not be null");
        if (providerAnalysisId == null || providerAnalysisId.isBlank()) {
            throw new IllegalArgumentException("providerAnalysisId must not be blank");
        }
        Objects.requireNonNull(status, "status must not be null");
        submittedAt = submittedAt == null ? Instant.now() : submittedAt;
    }
}
