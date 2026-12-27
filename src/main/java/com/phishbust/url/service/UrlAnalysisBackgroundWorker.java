package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.config.AsyncExecutionConfig;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.config.UrlAnalysisProperties;
import com.phishbust.integration.ai.AiAnalysisService;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.lexical.LexicalAnalysisEngine;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import com.phishbust.url.verdict.EvidenceItem;
import com.phishbust.url.verdict.VerdictEvidenceContext;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Component;

/**
 * Dispatches and executes URL analysis background tasks on the bounded
 * {@link AsyncExecutionConfig#URL_ANALYSIS_EXECUTOR} thread pool.
 *
 * <p>Thread-safety and resilience guarantees:
 * <ul>
 *   <li>Receives only immutable {@link UrlAnalysisBackgroundTask} payloads; never shares managed
 *       JPA entities across threads.</li>
 *   <li>Handles queue saturation ({@link TaskRejectedException} / {@link RejectedExecutionException})
 *       safely by transitioning the persisted {@code PENDING} record to {@code FAILED} /
 *       {@code COULD_NOT_VERIFY} rather than leaving it permanently stuck.</li>
 *   <li>Handles external provider failures and unexpected worker exceptions safely without logging
 *       raw URLs, query parameters, or secrets.</li>
 * </ul>
 */
@Component
public class UrlAnalysisBackgroundWorker {

    private static final Logger log = LoggerFactory.getLogger(UrlAnalysisBackgroundWorker.class);

    private final Executor executor;
    private final UrlThreatIntelligenceOrchestrator orchestrator;
    private final UrlAnalysisRecordRepository repository;
    private final LexicalAnalysisEngine lexicalAnalysisEngine;
    private final LexicalAnalysisProperties lexicalAnalysisProperties;
    private final AiAnalysisService aiAnalysisService;
    private final VerdictPolicy verdictPolicy;
    private final UrlAnalysisProperties urlAnalysisProperties;
    private final AnalysisStateMachine stateMachine;

    public UrlAnalysisBackgroundWorker(
            @Qualifier(AsyncExecutionConfig.URL_ANALYSIS_EXECUTOR) Executor executor,
            UrlThreatIntelligenceOrchestrator orchestrator,
            UrlAnalysisRecordRepository repository,
            LexicalAnalysisEngine lexicalAnalysisEngine,
            LexicalAnalysisProperties lexicalAnalysisProperties,
            AiAnalysisService aiAnalysisService,
            VerdictPolicy verdictPolicy,
            UrlAnalysisProperties urlAnalysisProperties,
            AnalysisStateMachine stateMachine
    ) {
        this.executor = executor;
        this.orchestrator = orchestrator;
        this.repository = repository;
        this.lexicalAnalysisEngine = lexicalAnalysisEngine;
        this.lexicalAnalysisProperties = lexicalAnalysisProperties;
        this.aiAnalysisService = aiAnalysisService;
        this.verdictPolicy = verdictPolicy;
        this.urlAnalysisProperties = urlAnalysisProperties;
        this.stateMachine = stateMachine;
    }

    /**
     * Submits a persisted analysis task to the bounded background executor.
     *
     * @param task immutable background task payload
     * @return {@code true} if accepted by the executor; {@code false} if rejected due to saturation
     *         (in which case the record is safely persisted as {@code FAILED})
     */
    public boolean dispatch(UrlAnalysisBackgroundTask task) {
        try {
            executor.execute(() -> execute(task));
            return true;
        } catch (RejectedExecutionException ex) {
            log.warn("Background analysis executor saturated; rejecting recordId {} (urlHash {})",
                    task.recordId(), task.urlHash());
            persistRejectionFailure(task.recordId());
            return false;
        }
    }

    /**
     * Executes the background URL analysis workflow on a worker thread.
     */
    public void execute(UrlAnalysisBackgroundTask task) {
        UUID recordId = task.recordId();
        try {
            orchestrator.submitPersistedRecord(recordId);
        } catch (ThreatIntelligenceException ex) {
            log.warn("Background threat intelligence submission failed with code {} for recordId {}",
                    ex.getErrorCode(), recordId);
            evaluateAndPersistFailedVerdict(recordId, task.normalizedUrl(), task.urlHash());
        } catch (OptimisticLockingFailureException ex) {
            log.debug("Concurrent update detected while processing recordId {}; skipping duplicate write", recordId);
        } catch (RuntimeException ex) {
            log.error("Unexpected background processing error ({}) for recordId {}",
                    ex.getClass().getSimpleName(), recordId);
            markUnexpectedFailure(recordId, task.normalizedUrl(), task.urlHash());
        }
    }

    private void persistRejectionFailure(UUID recordId) {
        repository.findById(recordId).ifPresent(record -> {
            if (stateMachine.isValidTransition(record.getAnalysisStatus(), AnalysisStatus.FAILED)) {
                record.setAnalysisStatus(AnalysisStatus.FAILED);
                record.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
                record.setRiskLevel(RiskLevel.UNKNOWN);
                record.setVerdictPolicyVersion(verdictPolicy.policyVersion());
                record.setVerdictEvaluatedAt(Instant.now());
                record.setVerdictSummary("Background analysis capacity is temporarily saturated; please retry later.");
                record.setCacheExpiresAt(Instant.now().plus(urlAnalysisProperties.failedCacheTtl()));
                repository.save(record);
            }
        });
    }

    private void markUnexpectedFailure(UUID recordId, String normalizedUrl, String urlHash) {
        repository.findById(recordId).ifPresent(record -> {
            if (record.getAnalysisStatus() == AnalysisStatus.COMPLETED) {
                return;
            }
            if (stateMachine.isValidTransition(record.getAnalysisStatus(), AnalysisStatus.FAILED)) {
                record.setAnalysisStatus(AnalysisStatus.FAILED);
                record.setCacheExpiresAt(Instant.now().plus(urlAnalysisProperties.failedCacheTtl()));
                repository.save(record);
            }
            evaluateAndPersistFailedVerdict(recordId, normalizedUrl, urlHash);
        });
    }

    private void evaluateAndPersistFailedVerdict(UUID recordId, String normalizedUrl, String urlHash) {
        repository.findById(recordId).ifPresent(record -> {
            if (record.getAnalysisStatus() != AnalysisStatus.FAILED) {
                return;
            }
            List<SecuritySignal> lexicalSignals = lexicalAnalysisEngine.analyze(normalizedUrl);
            List<EvidenceItem> aiEvidence = aiAnalysisService.evaluateUrl(normalizedUrl, urlHash, lexicalSignals)
                    .map(List::of)
                    .orElse(List.of());
            VerdictEvaluation evaluation = verdictPolicy.evaluate(new VerdictEvidenceContext(
                    AnalysisStatus.FAILED,
                    record.getDetectionStats(),
                    record.getAnalyzedAt(),
                    lexicalSignals,
                    lexicalAnalysisProperties.enabled(),
                    aiEvidence,
                    Instant.now()
            ));
            record.setDecisionStatus(evaluation.decisionStatus() == DecisionStatus.SAFE
                    ? DecisionStatus.COULD_NOT_VERIFY
                    : evaluation.decisionStatus());
            record.setRiskLevel(evaluation.riskLevel() != null ? evaluation.riskLevel() : RiskLevel.UNKNOWN);
            record.setVerdictPolicyVersion(evaluation.policyVersion());
            record.setVerdictEvaluatedAt(evaluation.evaluatedAt());
            record.setVerdictSummary(truncateSummary(evaluation.summary()));
            repository.save(record);
        });
    }

    private String truncateSummary(String summary) {
        if (summary == null || summary.length() <= 512) {
            return summary;
        }
        return summary.substring(0, 512);
    }
}
