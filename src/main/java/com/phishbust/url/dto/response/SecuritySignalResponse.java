package com.phishbust.url.dto.response;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/**
 * API response representation of a single security signal.
 */
@Schema(description = "Explainable security signal detected during analysis")
public record SecuritySignalResponse(
        @Schema(description = "Machine-readable signal identifier", example = "SUSPICIOUS_KEYWORD")
        String code,
        @Schema(description = "Analysis module that produced the signal", example = "LEXICAL_ANALYSIS")
        AnalysisSource source,
        @Schema(description = "Signal severity (INFO, LOW, MEDIUM, HIGH)", example = "LOW")
        SignalSeverity severity,
        @Schema(description = "Human-readable explanation without exposing sensitive query values")
        String description,
        @Schema(description = "UTC timestamp when the signal was detected")
        Instant detectedAt
) {
}
