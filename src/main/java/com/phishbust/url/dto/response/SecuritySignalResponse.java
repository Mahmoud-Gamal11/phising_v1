package com.phishbust.url.dto.response;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import java.time.Instant;

/**
 * API response representation of a single security signal.
 */
public record SecuritySignalResponse(
        String code,
        AnalysisSource source,
        SignalSeverity severity,
        String description,
        Instant detectedAt
) {
}
