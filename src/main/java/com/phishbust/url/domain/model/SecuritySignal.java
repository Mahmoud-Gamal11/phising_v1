package com.phishbust.url.domain.model;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import java.time.Instant;
import java.util.Objects;

/**
 * Represents a single provider-agnostic security indicator observed during URL analysis.
 * Designed so future modules (heuristics, AI classifiers, threat intelligence) can emit
 * uniform signals without coupling the domain model to any specific provider.
 */
public record SecuritySignal(
        String code,
        AnalysisSource source,
        SignalSeverity severity,
        String description,
        Instant detectedAt
) {

    public SecuritySignal {
        Objects.requireNonNull(code, "code must not be null");
        Objects.requireNonNull(source, "source must not be null");
        Objects.requireNonNull(severity, "severity must not be null");
        Objects.requireNonNull(description, "description must not be null");
    }
}
