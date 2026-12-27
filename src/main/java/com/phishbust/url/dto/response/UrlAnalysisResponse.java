package com.phishbust.url.dto.response;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.enums.AnalysisResolution;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * API response representation of a URL analysis result suitable for browser extension,
 * web frontend, and service-to-service consumption.
 */
@Schema(description = "URL phishing analysis status, detection statistics, lexical signals, and multi-signal verdict")
@JsonInclude(JsonInclude.Include.NON_NULL)
public record UrlAnalysisResponse(
        @Schema(description = "Unique UUID identifying this analysis record")
        UUID analysisId,
        @Schema(description = "Original validated URL submitted by the client", example = "https://example.com/login")
        String originalUrl,
        @Schema(description = "Deterministically normalized URL used for SHA-256 deduplication", example = "https://example.com/login")
        String normalizedUrl,
        @Schema(description = "Current processing lifecycle state (PENDING, ANALYZING, COMPLETED, FAILED)")
        AnalysisStatus analysisStatus,
        @Schema(description = "Security decision (SAFE, SUSPICIOUS, DANGEROUS, COULD_NOT_VERIFY)")
        DecisionStatus decisionStatus,
        @Schema(description = "Assessed risk severity (LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN)")
        RiskLevel riskLevel,
        @Schema(description = "External security engine detection counts (all zeros while pending/failed)")
        DetectionStatsResponse detectionStats,
        @Schema(description = "Primary threat intelligence source used for this record")
        AnalysisSource analysisSource,
        @Schema(description = "How this request was resolved (NEW_ANALYSIS, PENDING_REUSE, CACHE_HIT, FAILED_COOLDOWN, RETRIEVED)")
        AnalysisResolution resolution,
        @Schema(description = "Explainable lexical security signals extracted deterministically without network calls")
        List<SecuritySignalResponse> signals,
        @Schema(description = "UTC timestamp when the analysis record was created")
        Instant createdAt,
        @Schema(description = "UTC timestamp when external threat intelligence completed analysis")
        Instant analyzedAt,
        @Schema(description = "UTC timestamp when the completed cache entry or failed cooldown expires")
        Instant cacheExpiresAt,
        @Schema(description = "Suggested delay in seconds before polling again (when in progress) or retrying (during failure cooldown)", example = "5")
        Long retryAfterSeconds,
        @Schema(description = "Human-readable explanation of the verdict")
        String verdictSummary,
        @Schema(description = "Ordered list of reasons supporting the verdict")
        List<String> verdictReasons,
        @Schema(description = "Per-source evidence assessments evaluated by the multi-signal verdict policy")
        List<EvidenceSummaryResponse> evidence,
        @Schema(description = "Identifier of the verdict policy version that produced this assessment", example = "v2-multi-signal")
        String verdictPolicyVersion,
        @Schema(description = "UTC timestamp when the verdict policy evaluated this record")
        Instant verdictEvaluatedAt
) {

    public UrlAnalysisResponse {
        signals = signals == null ? List.of() : List.copyOf(signals);
        verdictReasons = verdictReasons == null ? List.of() : List.copyOf(verdictReasons);
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
    }
}
