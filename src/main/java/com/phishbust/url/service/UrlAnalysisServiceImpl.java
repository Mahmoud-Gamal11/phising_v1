package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.common.exception.ResourceNotFoundException;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.config.VirusTotalProperties;
import com.phishbust.integration.ai.AiAnalysisService;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.enums.AnalysisResolution;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.lexical.LexicalAnalysisEngine;
import com.phishbust.url.mapper.UrlAnalysisMapper;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import com.phishbust.url.service.UrlThreatIntelligenceOrchestrator.PendingRegistration;
import com.phishbust.url.verdict.EvidenceItem;
import com.phishbust.url.verdict.VerdictEvidenceContext;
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
 * completed cache lookup, failed cooldown enforcement, non-blocking asynchronous background
 * submission, pending analysis reuse, lexical signal extraction, AI evidence foundation, and
 * versioned multi-signal verdict evaluation.
 *
 * <p>Request-thread non-blocking guarantee: {@link #analyzeUrl(String)} performs zero external
 * HTTP calls; new analyses persist {@code PENDING} and dispatch work to
 * {@link UrlAnalysisBackgroundWorker} before returning {@code 202 Accepted}.
 */
@Service
public class UrlAnalysisServiceImpl implements UrlAnalysisService {

    private static final Logger log = LoggerFactory.getLogger(UrlAnalysisServiceImpl.class);

    private final UrlValidator urlValidator;
    private final UrlNormalizer urlNormalizer;
    private final UrlHasher urlHasher;
    private final UrlThreatIntelligenceOrchestrator orchestrator;
    private final UrlAnalysisBackgroundWorker backgroundWorker;
    private final UrlAnalysisRecordRepository repository;
    private final UrlAnalysisMapper mapper;
    private final VerdictPolicy verdictPolicy;
    private final VirusTotalProperties virusTotalProperties;
    private final LexicalAnalysisEngine lexicalAnalysisEngine;
    private final LexicalAnalysisProperties lexicalAnalysisProperties;
    private final AiAnalysisService aiAnalysisService;

    public UrlAnalysisServiceImpl(
            UrlValidator urlValidator,
            UrlNormalizer urlNormalizer,
            UrlHasher urlHasher,
            UrlThreatIntelligenceOrchestrator orchestrator,
            UrlAnalysisBackgroundWorker backgroundWorker,
            UrlAnalysisRecordRepository repository,
            UrlAnalysisMapper mapper,
            VerdictPolicy verdictPolicy,
            VirusTotalProperties virusTotalProperties,
            LexicalAnalysisEngine lexicalAnalysisEngine,
            LexicalAnalysisProperties lexicalAnalysisProperties,
            AiAnalysisService aiAnalysisService
    ) {
        this.urlValidator = urlValidator;
        this.urlNormalizer = urlNormalizer;
        this.urlHasher = urlHasher;
        this.orchestrator = orchestrator;
        this.backgroundWorker = backgroundWorker;
        this.repository = repository;
        this.mapper = mapper;
        this.verdictPolicy = verdictPolicy;
        this.virusTotalProperties = virusTotalProperties;
        this.lexicalAnalysisEngine = lexicalAnalysisEngine;
        this.lexicalAnalysisProperties = lexicalAnalysisProperties;
        this.aiAnalysisService = aiAnalysisService;
    }

    @Override
    public UrlAnalysisResult analyzeUrl(String rawUrl) {
        String validatedUrl = urlValidator.validate(rawUrl);
        String normalizedUrl = urlNormalizer.normalize(validatedUrl);
        String urlHash = urlHasher.sha256Hex(normalizedUrl);
        List<SecuritySignal> lexicalSignals = lexicalAnalysisEngine.analyze(normalizedUrl);

        // 1. Check active COMPLETED cache (explicitly excludes FAILED records; never repeats AI/VT)
        Optional<UrlAnalysisRecord> completedCache = orchestrator.findActiveCompletedCache(urlHash);
        if (completedCache.isPresent()) {
            EvaluatedRecord evaluated = evaluateAndPersistIfVersionChanged(completedCache.get(), lexicalSignals, List.of());
            return mapper.toDomain(evaluated.record(), lexicalSignals, AnalysisResolution.CACHE_HIT, null, evaluated.evaluation());
        }

        // 2. Check active FAILED cooldown (avoid immediately resubmitting during cooldown)
        Optional<UrlAnalysisRecord> failedCooldown = orchestrator.findActiveFailedRecord(urlHash);
        if (failedCooldown.isPresent()) {
            EvaluatedRecord evaluated = evaluateAndPersistIfVersionChanged(failedCooldown.get(), lexicalSignals, List.of());
            Long retryAfter = computeRemainingSeconds(evaluated.record().getCacheExpiresAt());
            return mapper.toDomain(evaluated.record(), lexicalSignals, AnalysisResolution.FAILED_COOLDOWN, retryAfter, evaluated.evaluation());
        }

        // 3. Reuse active PENDING/ANALYZING record OR persist PENDING and dispatch background worker
        UrlAnalysisRecord candidate = new UrlAnalysisRecord(
                validatedUrl,
                normalizedUrl,
                urlHash,
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );

        PendingRegistration registration = orchestrator.registerOrReusePending(candidate);
        UrlAnalysisRecord persisted = registration.record();

        if (registration.reused()) {
            VerdictEvaluation evaluation = evaluateCurrentEvidence(persisted, lexicalSignals, List.of());
            persisted.setDecisionStatus(evaluation.decisionStatus());
            persisted.setRiskLevel(evaluation.riskLevel());
            Long retryAfter = computeRetryAfterForStatus(persisted);
            return mapper.toDomain(persisted, lexicalSignals, AnalysisResolution.PENDING_REUSE, retryAfter, evaluation);
        }

        // Dispatch immutable task (only IDs/Strings, never JPA entity) to bounded background executor
        UrlAnalysisBackgroundTask task = new UrlAnalysisBackgroundTask(
                persisted.getId(),
                persisted.getNormalizedUrl(),
                persisted.getUrlHash()
        );
        boolean dispatched = backgroundWorker.dispatch(task);

        if (!dispatched) {
            // Queue saturated: backgroundWorker persisted FAILED + COULD_NOT_VERIFY cleanly
            UrlAnalysisRecord rejected = repository.findById(persisted.getId()).orElse(persisted);
            rejected = ensureFailedStatus(rejected);
            VerdictEvaluation evaluation = evaluateCurrentEvidence(rejected, lexicalSignals, List.of());
            Long retryAfter = computeRemainingSeconds(rejected.getCacheExpiresAt());
            return mapper.toDomain(rejected, lexicalSignals, AnalysisResolution.NEW_ANALYSIS, retryAfter, evaluation);
        }

        VerdictEvaluation evaluation = evaluateCurrentEvidence(persisted, lexicalSignals, List.of());
        persisted.setDecisionStatus(evaluation.decisionStatus());
        persisted.setRiskLevel(evaluation.riskLevel());
        Long retryAfter = computeRetryAfterForStatus(persisted);
        return mapper.toDomain(persisted, lexicalSignals, AnalysisResolution.NEW_ANALYSIS, retryAfter, evaluation);
    }

    @Override
    public UrlAnalysisResult getAnalysisById(UUID analysisId) {
        UrlAnalysisRecord record = repository.findById(analysisId)
                .orElseThrow(() -> new ResourceNotFoundException("URL analysis record not found."));

        boolean refreshedFromInProgress = false;
        if (record.getAnalysisStatus() == AnalysisStatus.PENDING
                || record.getAnalysisStatus() == AnalysisStatus.ANALYZING) {
            refreshedFromInProgress = true;
            try {
                record = orchestrator.refreshAnalysisStatus(analysisId);
            } catch (ThreatIntelligenceException ex) {
                log.warn("Threat intelligence status refresh failed with code {} for analysisId {}",
                        ex.getErrorCode(), analysisId);
                record = repository.findById(analysisId).orElse(record);
                record = ensureFailedStatus(record);
            }
        }

        // Regenerate stateless lexical signals deterministically from stored normalizedUrl
        List<SecuritySignal> lexicalSignals = lexicalAnalysisEngine.analyze(record.getNormalizedUrl());

        // Invoke AI evidence only on fresh completion/refresh or first-time verdict evaluation;
        // do not repeat external AI inference during policy-version reevaluation of an already-evaluated record.
        boolean shouldInvokeAi = refreshedFromInProgress || record.getDecisionStatus() == null;
        List<EvidenceItem> aiEvidence = shouldInvokeAi
                ? collectAiEvidence(record.getNormalizedUrl(), record.getUrlHash(), lexicalSignals)
                : List.of();

        VerdictEvaluation evaluation;
        if (record.getAnalysisStatus() == AnalysisStatus.COMPLETED
                || record.getAnalysisStatus() == AnalysisStatus.FAILED) {
            EvaluatedRecord evaluated = evaluateAndPersistIfVersionChanged(record, lexicalSignals, aiEvidence);
            record = evaluated.record();
            evaluation = evaluated.evaluation();
        } else {
            evaluation = evaluateCurrentEvidence(record, lexicalSignals, aiEvidence);
            record.setDecisionStatus(evaluation.decisionStatus());
            record.setRiskLevel(evaluation.riskLevel());
        }

        Long retryAfter = computeRetryAfterForStatus(record);
        return mapper.toDomain(record, lexicalSignals, AnalysisResolution.RETRIEVED, retryAfter, evaluation);
    }

    private List<EvidenceItem> collectAiEvidence(
            String normalizedUrl,
            String urlHash,
            List<SecuritySignal> lexicalSignals
    ) {
        return aiAnalysisService.evaluateUrl(normalizedUrl, urlHash, lexicalSignals)
                .map(List::of)
                .orElse(List.of());
    }

    /**
     * Evaluates the verdict against the active policy version and persists ONLY when the stored
     * record lacks a verdict or was evaluated under a different policy version.
     * Never modifies {@code analyzedAt}, {@code cacheExpiresAt}, or VirusTotal detection stats.
     */
    private EvaluatedRecord evaluateAndPersistIfVersionChanged(
            UrlAnalysisRecord record,
            List<SecuritySignal> signals,
            List<EvidenceItem> additionalEvidence
    ) {
        VerdictEvaluation evaluation = evaluateCurrentEvidence(record, signals, additionalEvidence);
        String activeVersion = verdictPolicy.policyVersion();
        boolean needsPersistence = record.getDecisionStatus() == null
                || !activeVersion.equals(record.getVerdictPolicyVersion());

        if (needsPersistence) {
            record.setDecisionStatus(evaluation.decisionStatus());
            record.setRiskLevel(evaluation.riskLevel());
            record.setVerdictPolicyVersion(evaluation.policyVersion());
            record.setVerdictEvaluatedAt(evaluation.evaluatedAt());
            record.setVerdictSummary(truncateSummary(evaluation.summary()));
            UrlAnalysisRecord saved = repository.save(record);
            return new EvaluatedRecord(saved, evaluation);
        }

        return new EvaluatedRecord(record, evaluation);
    }

    private VerdictEvaluation evaluateCurrentEvidence(
            UrlAnalysisRecord record,
            List<SecuritySignal> signals,
            List<EvidenceItem> additionalEvidence
    ) {
        VerdictEvidenceContext context = new VerdictEvidenceContext(
                record.getAnalysisStatus(),
                record.getDetectionStats(),
                record.getAnalyzedAt(),
                signals,
                lexicalAnalysisProperties.enabled(),
                additionalEvidence,
                Instant.now()
        );
        return verdictPolicy.evaluate(context);
    }

    private UrlAnalysisRecord ensureFailedStatus(UrlAnalysisRecord record) {
        if (record.getAnalysisStatus() != AnalysisStatus.FAILED) {
            record.setAnalysisStatus(AnalysisStatus.FAILED);
        }
        if (record.getDecisionStatus() == DecisionStatus.SAFE) {
            record.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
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

    private String truncateSummary(String summary) {
        if (summary == null || summary.length() <= 512) {
            return summary;
        }
        return summary.substring(0, 512);
    }

    private record EvaluatedRecord(UrlAnalysisRecord record, VerdictEvaluation evaluation) {
    }
}
