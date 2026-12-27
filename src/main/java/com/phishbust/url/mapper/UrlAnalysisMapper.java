package com.phishbust.url.mapper;

import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.enums.AnalysisResolution;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.dto.response.DetectionStatsResponse;
import com.phishbust.url.dto.response.EvidenceSummaryResponse;
import com.phishbust.url.dto.response.SecuritySignalResponse;
import com.phishbust.url.dto.response.UrlAnalysisResponse;
import com.phishbust.url.verdict.EvidenceItem;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Maps between URL analysis persistence entities, domain models, verdict evaluations, and API DTOs.
 */
@Component
public class UrlAnalysisMapper {

    /**
     * Converts a persistence entity into a domain result with default resolution metadata.
     */
    public UrlAnalysisResult toDomain(UrlAnalysisRecord record, List<SecuritySignal> signals) {
        return toDomain(record, signals, AnalysisResolution.RETRIEVED, null, null);
    }

    /**
     * Converts a persistence entity and workflow metadata into a domain result.
     */
    public UrlAnalysisResult toDomain(
            UrlAnalysisRecord record,
            List<SecuritySignal> signals,
            AnalysisResolution resolution,
            Long retryAfterSeconds
    ) {
        return toDomain(record, signals, resolution, retryAfterSeconds, null);
    }

    /**
     * Converts a persistence entity, workflow metadata, and verdict evaluation into a domain result.
     */
    public UrlAnalysisResult toDomain(
            UrlAnalysisRecord record,
            List<SecuritySignal> signals,
            AnalysisResolution resolution,
            Long retryAfterSeconds,
            VerdictEvaluation evaluation
    ) {
        return new UrlAnalysisResult(
                record.getId(),
                record.getOriginalUrl(),
                record.getNormalizedUrl(),
                record.getUrlHash(),
                record.getAnalysisStatus(),
                record.getDecisionStatus(),
                record.getRiskLevel(),
                record.getDetectionStats(),
                record.getAnalysisSource(),
                resolution,
                signals,
                record.getCreatedAt(),
                record.getAnalyzedAt(),
                record.getCacheExpiresAt(),
                retryAfterSeconds,
                evaluation != null ? evaluation.summary() : record.getVerdictSummary(),
                evaluation != null ? evaluation.reasons() : List.of(),
                evaluation != null ? evaluation.evidence() : List.of(),
                evaluation != null ? evaluation.policyVersion() : record.getVerdictPolicyVersion(),
                record.getVerdictEvaluatedAt() != null
                        ? record.getVerdictEvaluatedAt()
                        : (evaluation != null ? evaluation.evaluatedAt() : null)
        );
    }

    /**
     * Converts a domain result into an immutable API response DTO.
     */
    public UrlAnalysisResponse toResponse(UrlAnalysisResult result) {
        return new UrlAnalysisResponse(
                result.id(),
                result.originalUrl(),
                result.normalizedUrl(),
                result.analysisStatus(),
                result.decisionStatus(),
                result.riskLevel(),
                toDetectionStatsResponse(result.detectionStats()),
                result.analysisSource(),
                result.resolution(),
                result.signals().stream().map(this::toSecuritySignalResponse).toList(),
                result.createdAt(),
                result.analyzedAt(),
                result.cacheExpiresAt(),
                result.retryAfterSeconds(),
                result.verdictSummary(),
                result.verdictReasons(),
                result.evidence().stream().map(this::toEvidenceSummaryResponse).toList(),
                result.verdictPolicyVersion(),
                result.verdictEvaluatedAt()
        );
    }

    private DetectionStatsResponse toDetectionStatsResponse(DetectionStats stats) {
        DetectionStats safeStats = stats == null ? DetectionStats.empty() : stats;
        return new DetectionStatsResponse(
                safeStats.maliciousCount(),
                safeStats.suspiciousCount(),
                safeStats.harmlessCount(),
                safeStats.undetectedCount(),
                safeStats.timeoutCount(),
                safeStats.totalEngines()
        );
    }

    private SecuritySignalResponse toSecuritySignalResponse(SecuritySignal signal) {
        return new SecuritySignalResponse(
                signal.code(),
                signal.source(),
                signal.severity(),
                signal.description(),
                signal.detectedAt()
        );
    }

    private EvidenceSummaryResponse toEvidenceSummaryResponse(EvidenceItem item) {
        return new EvidenceSummaryResponse(
                item.source(),
                item.evidenceType(),
                item.availability(),
                item.assessment(),
                item.severity(),
                item.observedAt(),
                item.explanation(),
                item.reliabilityLimitation()
        );
    }
}
