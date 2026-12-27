package com.phishbust.url.dto.response;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.verdict.EvidenceAssessment;
import com.phishbust.url.verdict.EvidenceAvailability;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/**
 * API response representation of a single security evidence source considered by the verdict policy.
 */
@Schema(description = "Typed evidence summary contributed by one analysis source to the multi-signal verdict")
@JsonInclude(JsonInclude.Include.NON_NULL)
public record EvidenceSummaryResponse(
        @Schema(description = "Source producing this evidence (VIRUSTOTAL, LEXICAL_ANALYSIS, AI_MODEL)")
        AnalysisSource source,
        @Schema(description = "Type identifier of the evidence", example = "THREAT_INTELLIGENCE_SCAN")
        String evidenceType,
        @Schema(description = "Availability state (AVAILABLE, PENDING, UNAVAILABLE, FAILED, STALE, INCOMPLETE)")
        EvidenceAvailability availability,
        @Schema(description = "Normalized assessment (CLEAN, SUSPICIOUS, MALICIOUS, INCONCLUSIVE)")
        EvidenceAssessment assessment,
        @Schema(description = "Severity derived from this evidence source")
        SignalSeverity severity,
        @Schema(description = "UTC timestamp when this evidence was observed")
        Instant observedAt,
        @Schema(description = "Human-readable explanation of this evidence assessment")
        String explanation,
        @Schema(description = "Documented reliability limitation of this evidence source, if any")
        String reliabilityLimitation
) {
}
