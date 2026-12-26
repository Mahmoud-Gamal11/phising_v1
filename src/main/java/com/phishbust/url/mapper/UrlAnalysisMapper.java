package com.phishbust.url.mapper;

import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.enums.AnalysisResolution;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.dto.response.DetectionStatsResponse;
import com.phishbust.url.dto.response.SecuritySignalResponse;
import com.phishbust.url.dto.response.UrlAnalysisResponse;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Maps between URL analysis persistence entities, domain models, and API response DTOs.
 */
@Component
public class UrlAnalysisMapper {

    /**
     * Converts a persistence entity into a domain result with default resolution metadata.
     */
    public UrlAnalysisResult toDomain(UrlAnalysisRecord record, List<SecuritySignal> signals) {
        return toDomain(record, signals, AnalysisResolution.RETRIEVED, null);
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
                retryAfterSeconds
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
                result.retryAfterSeconds()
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
}
