package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.common.exception.ResourceNotFoundException;
import com.phishbust.config.VirusTotalProperties;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.enums.AnalysisResolution;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.lexical.LexicalAnalysisEngine;
import com.phishbust.url.mapper.UrlAnalysisMapper;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Core URL analysis workflow service connecting validation, normalization, SHA-256 hashing,
 * completed cache lookup, failed cooldown enforcement, pending analysis reuse, asynchronous
 * threat intelligence orchestration, and verdict policy evaluation.
 *
 * <p>Never logs raw URLs, query parameters, or provider credentials.
 */
@Service
public class UrlAnalysisServiceImpl implements UrlAnalysisService {

    private static final Logger log = LoggerFactory.getLogger(UrlAnalysisServiceImpl.class);

    private final UrlValidator urlValidator;
    private final UrlNormalizer urlNormalizer;
    private final UrlHasher urlHasher;
    private final UrlThreatIntelligenceOrchestrator orchestrator;
    private final UrlAnalysisRecordRepository repository;
    private final UrlAnalysisMapper mapper;
    private final VerdictPolicy verdictPolicy;
    private final VirusTotalProperties virusTotalProperties;
    private final LexicalAnalysisEngine lexicalAnalysisEngine;

    public UrlAnalysisServiceImpl(
            UrlValidator urlValidator,
            UrlNormalizer urlNormalizer,
            UrlHasher urlHasher,
            UrlThreatIntelligenceOrchestrator orchestrator,
            UrlAnalysisRecordRepository repository,
            UrlAnalysisMapper mapper,
            VerdictPolicy verdictPolicy,
            VirusTotalProperties virusTotalProperties,
            LexicalAnalysisEngine lexicalAnalysisEngine
    ) {
        this.urlValidator = urlValidator;
        this.urlNormalizer = urlNormalizer;
        this.urlHasher = urlHasher;
        this.orchestrator = orchestrator;
        this.repository = repository;
        this.mapper = mapper;
        this.verdictPolicy = verdictPolicy;
        this.virusTotalProperties = virusTotalProperties;
        this.lexicalAnalysisEngine = lexicalAnalysisEngine;
    }

    @Override
    public UrlAnalysisResult analyzeUrl(String rawUrl) {
        String validatedUrl = urlValidator.validate(rawUrl);
        String normalizedUrl = urlNormalizer.normalize(validatedUrl);
        String urlHash = urlHasher.sha256Hex(normalizedUrl);
        List<SecuritySignal> lexicalSignals = lexicalAnalysisEngine.analyze(normalizedUrl);

        // 1. Check active COMPLETED cache (explicitly excludes FAILED records)
        Optional<UrlAnalysisRecord> completedCache = orchestrator.findActiveCompletedCache(urlHash);
        if (completedCache.isPresent()) {
            UrlAnalysisRecord cached = ensureVerdictEvaluated(completedCache.get(), lexicalSignals);
            return mapper.toDomain(cached, lexicalSignals, AnalysisResolution.CACHE_HIT, null);
        }

        // 2. Check active FAILED cooldown (avoid immediately resubmitting during cooldown)
        Optional<UrlAnalysisRecord> failedCooldown = orchestrator.findActiveFailedRecord(urlHash);
        if (failedCooldown.isPresent()) {
            UrlAnalysisRecord failed = failedCooldown.get();
            Long retryAfter = computeRemainingSeconds(failed.getCacheExpiresAt());
            return mapper.toDomain(failed, lexicalSignals, AnalysisResolution.FAILED_COOLDOWN, retryAfter);
        }

        // 3. Reuse active PENDING/ANALYZING analysis or initiate new asynchronous submission
        UrlAnalysisRecord candidate = new UrlAnalysisRecord(
                validatedUrl,
                normalizedUrl,
                urlHash,
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );

        try {
            UrlAnalysisRecord persisted = orchestrator.submitOrReuseAnalysis(candidate);
            boolean reused = persisted != candidate;
            AnalysisResolution resolution = reused
                    ? AnalysisResolution.PENDING_REUSE
                    : AnalysisResolution.NEW_ANALYSIS;
            Long retryAfter = computeRetryAfterForStatus(persisted);
            return mapper.toDomain(persisted, lexicalSignals, resolution, retryAfter);
        } catch (ThreatIntelligenceException ex) {
            log.warn("Threat intelligence submission failed with code {} for urlHash {}", ex.getErrorCode(), urlHash);
            // Orchestrator has already persisted candidate as FAILED + COULD_NOT_VERIFY + UNKNOWN
            UrlAnalysisRecord failedRecord = ensureFailedState(candidate);
            Long retryAfter = computeRemainingSeconds(failedRecord.getCacheExpiresAt());
            return mapper.toDomain(failedRecord, lexicalSignals, AnalysisResolution.NEW_ANALYSIS, retryAfter);
        }
    }

    @Override
    public UrlAnalysisResult getAnalysisById(UUID analysisId) {
        UrlAnalysisRecord record = repository.findById(analysisId)
                .orElseThrow(() -> new ResourceNotFoundException("URL analysis record not found."));

        if (record.getAnalysisStatus() == AnalysisStatus.PENDING
                || record.getAnalysisStatus() == AnalysisStatus.ANALYZING) {
            try {
                record = orchestrator.refreshAnalysisStatus(analysisId);
            } catch (ThreatIntelligenceException ex) {
                log.warn("Threat intelligence status refresh failed with code {} for analysisId {}",
                        ex.getErrorCode(), analysisId);
                record = repository.findById(analysisId).orElse(record);
                record = ensureFailedState(record);
            }
        }

        // Regenerate stateless lexical signals deterministically from stored normalizedUrl
        List<SecuritySignal> lexicalSignals = lexicalAnalysisEngine.analyze(record.getNormalizedUrl());

        if (record.getAnalysisStatus() == AnalysisStatus.COMPLETED) {
            record = ensureVerdictEvaluated(record, lexicalSignals);
        }

        Long retryAfter = computeRetryAfterForStatus(record);
        return mapper.toDomain(record, lexicalSignals, AnalysisResolution.RETRIEVED, retryAfter);
    }

    private UrlAnalysisRecord ensureVerdictEvaluated(UrlAnalysisRecord record, List<SecuritySignal> signals) {
        if (record.getDecisionStatus() == null) {
            VerdictEvaluation evaluation = verdictPolicy.evaluate(
                    record.getAnalysisStatus(),
                    record.getDetectionStats(),
                    signals
            );
            record.setDecisionStatus(evaluation.decisionStatus());
            record.setRiskLevel(evaluation.riskLevel());
            return repository.save(record);
        }
        return record;
    }

    private UrlAnalysisRecord ensureFailedState(UrlAnalysisRecord record) {
        if (record.getAnalysisStatus() != AnalysisStatus.FAILED) {
            record.setAnalysisStatus(AnalysisStatus.FAILED);
        }
        if (record.getDecisionStatus() == null || record.getDecisionStatus() == DecisionStatus.SAFE) {
            record.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        }
        if (record.getRiskLevel() == null) {
            record.setRiskLevel(RiskLevel.UNKNOWN);
        }
        return record;
    }

    private Long computeRetryAfterForStatus(UrlAnalysisRecord record) {
        AnalysisStatus status = record.getAnalysisStatus();
        if (status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING) {
            return Math.max(1L, virusTotalProperties.pollInterval().toSeconds());
        }
        if (status == AnalysisStatus.FAILED) {
            return computeRemainingSeconds(record.getCacheExpiresAt());
        }
        return null;
    }

    private Long computeRemainingSeconds(Instant expiresAt) {
        if (expiresAt == null) {
            return null;
        }
        long seconds = Duration.between(Instant.now(), expiresAt).toSeconds();
        return Math.max(1L, seconds);
    }
}
