package com.phishbust.url.verdict;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import java.time.Instant;
import java.util.Objects;

/**
 * Provider-independent representation of security evidence contributed by an analysis module
 * (e.g., VirusTotal, Lexical Analysis, or future AI/ML and threat-intelligence modules).
 *
 * <p>Descriptions and reliability limitations must never contain raw URLs, query parameters,
 * credentials, or API keys.
 */
public record EvidenceItem(
        AnalysisSource source,
        String evidenceType,
        EvidenceAvailability availability,
        EvidenceAssessment assessment,
        SignalSeverity severity,
        Instant observedAt,
        String explanation,
        String reliabilityLimitation
) {

    public EvidenceItem {
        Objects.requireNonNull(source, "source must not be null");
        Objects.requireNonNull(evidenceType, "evidenceType must not be null");
        Objects.requireNonNull(availability, "availability must not be null");
        Objects.requireNonNull(assessment, "assessment must not be null");
        Objects.requireNonNull(explanation, "explanation must not be null");
    }
}
