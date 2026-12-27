package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.common.exception.InvalidRequestException;
import com.phishbust.common.exception.ResourceNotFoundException;
import com.phishbust.config.UrlAnalysisProperties;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceResult;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Coordinates the asynchronous threat intelligence lifecycle for {@link UrlAnalysisRecord}
 * entities using the provider-agnostic {@link ThreatIntelligenceProvider} port.
 *
 * <p>Concurrency and transaction guarantees:
 * <ul>
 *   <li>Database connections are NOT held open across external HTTP calls.</li>
 *   <li>Uses a 64-stripe in-process {@link ReentrantLock} keyed by {@code urlHash} to guarantee
 *       at most one active {@code PENDING}/{@code ANALYZING} record and one background dispatch
 *       per URL hash within a single JVM instance.</li>
 *   <li>Validates all status transitions through {@link AnalysisStateMachine}.</li>
 *   <li>Optimistic locking ({@code @Version} on {@link UrlAnalysisRecord}) prevents lost updates
 *       between concurrent background workers and status polling requests.</li>
 * </ul>
 */
@Service
public class UrlThreatIntelligenceOrchestrator {

    private static final int LOCK_STRIPES = 64;

    private final ThreatIntelligenceProvider threatIntelligenceProvider;
    private final UrlAnalysisRecordRepository repository;
    private final UrlAnalysisProperties urlAnalysisProperties;
    private final AnalysisStateMachine stateMachine;
    private final ReentrantLock[] submissionLocks;

    @Autowired
    public UrlThreatIntelligenceOrchestrator(
            ThreatIntelligenceProvider threatIntelligenceProvider,
            UrlAnalysisRecordRepository repository,
            UrlAnalysisProperties urlAnalysisProperties,
            AnalysisStateMachine stateMachine
    ) {
        this.threatIntelligenceProvider = threatIntelligenceProvider;
        this.repository = repository;
        this.urlAnalysisProperties = urlAnalysisProperties;
        this.stateMachine = stateMachine;
        this.submissionLocks = new ReentrantLock[LOCK_STRIPES];
        for (int i = 0; i < LOCK_STRIPES; i++) {
            this.submissionLocks[i] = new ReentrantLock();
        }
    }

    public UrlThreatIntelligenceOrchestrator(
            ThreatIntelligenceProvider threatIntelligenceProvider,
            UrlAnalysisRecordRepository repository,
            UrlAnalysisProperties urlAnalysisProperties
    ) {
        this(threatIntelligenceProvider, repository, urlAnalysisProperties, new AnalysisStateMachine());
    }

    /**
     * Outcome of registering a new pending analysis record or reusing an active one.
     */
    public record PendingRegistration(UrlAnalysisRecord record, boolean reused) {
    }

    /**
     * Atomically (within one JVM) reuses an existing non-stale {@code PENDING}/{@code ANALYZING}
     * record for the same {@code urlHash} or persists a new {@code PENDING} record ready for
     * background execution. Performs zero external HTTP calls.
     */
    public PendingRegistration registerOrReusePending(UrlAnalysisRecord candidate) {
        ReentrantLock lock = lockFor(candidate.getUrlHash());
        lock.lock();
        try {
            Instant now = Instant.now();
            Optional<UrlAnalysisRecord> existingActive = repository
                    .findFirstByUrlHashOrderByCreatedAtDesc(candidate.getUrlHash())
                    .filter(existing -> isReusableActive(existing, now));

            if (existingActive.isPresent()) {
                return new PendingRegistration(existingActive.get(), true);
            }

            candidate.setAnalysisStatus(AnalysisStatus.PENDING);
            UrlAnalysisRecord saved = repository.save(candidate);
            return new PendingRegistration(saved, false);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Executes external threat intelligence submission on a background worker thread for a
     * previously persisted {@code PENDING} record. Reloads the entity by ID so no managed JPA
     * entity is ever passed across thread boundaries.
     */
    public UrlAnalysisRecord submitPersistedRecord(UUID recordId) {
        UrlAnalysisRecord record = repository.findById(recordId)
                .orElseThrow(() -> new ResourceNotFoundException("URL analysis record not found."));

        if (record.getAnalysisStatus() == AnalysisStatus.COMPLETED
                || record.getAnalysisStatus() == AnalysisStatus.FAILED) {
            return record;
        }
        if (record.getVirusTotalAnalysisId() != null && !record.getVirusTotalAnalysisId().isBlank()) {
            return record;
        }

        // Transition PENDING -> ANALYZING before external I/O (short repo call, no open tx during HTTP)
        stateMachine.validateTransition(record.getAnalysisStatus(), AnalysisStatus.ANALYZING);
        record.setAnalysisStatus(AnalysisStatus.ANALYZING);
        record = repository.save(record);

        try {
            ThreatIntelligenceSubmission submission =
                    threatIntelligenceProvider.submitUrl(record.getNormalizedUrl());

            // Reload fresh version after external HTTP call
            UrlAnalysisRecord fresh = repository.findById(recordId).orElse(record);
            if (fresh.getAnalysisStatus() == AnalysisStatus.COMPLETED
                    || fresh.getAnalysisStatus() == AnalysisStatus.FAILED) {
                return fresh;
            }
            fresh.setVirusTotalAnalysisId(submission.providerAnalysisId());
            fresh.setAnalysisSource(submission.source());
            stateMachine.validateTransition(fresh.getAnalysisStatus(), AnalysisStatus.ANALYZING);
            fresh.setAnalysisStatus(AnalysisStatus.ANALYZING);
            return repository.save(fresh);
        } catch (ThreatIntelligenceException ex) {
            UrlAnalysisRecord fresh = repository.findById(recordId).orElse(record);
            if (fresh.getAnalysisStatus() != AnalysisStatus.COMPLETED) {
                markFailed(fresh);
                repository.save(fresh);
            }
            throw ex;
        }
    }

    /**
     * Returns an active (non-expired) {@link AnalysisStatus#COMPLETED} cached record for the
     * given URL hash, explicitly excluding {@link AnalysisStatus#FAILED} records.
     */
    public Optional<UrlAnalysisRecord> findActiveCompletedCache(String urlHash) {
        return repository.findFirstByUrlHashAndAnalysisStatusAndCacheExpiresAtAfterOrderByAnalyzedAtDesc(
                urlHash,
                AnalysisStatus.COMPLETED,
                Instant.now()
        );
    }

    /**
     * Returns an active (within {@code failedCacheTtl}) {@link AnalysisStatus#FAILED} record for
     * the given URL hash.
     */
    public Optional<UrlAnalysisRecord> findActiveFailedRecord(String urlHash) {
        return repository.findFirstByUrlHashAndAnalysisStatusAndCacheExpiresAtAfterOrderByUpdatedAtDesc(
                urlHash,
                AnalysisStatus.FAILED,
                Instant.now()
        );
    }

    /**
     * Synchronous reuse-or-submit helper retained for direct orchestrator callers and backward
     * compatibility with Phase 2/2.1 tests.
     */
    public UrlAnalysisRecord submitOrReuseAnalysis(UrlAnalysisRecord newRecord) {
        ReentrantLock lock = lockFor(newRecord.getUrlHash());
        lock.lock();
        try {
            Instant now = Instant.now();
            Optional<UrlAnalysisRecord> existingActive = repository
                    .findFirstByUrlHashOrderByCreatedAtDesc(newRecord.getUrlHash())
                    .filter(existing -> isReusableInProgress(existing, now));

            if (existingActive.isPresent()) {
                return existingActive.get();
            }

            try {
                ThreatIntelligenceSubmission submission =
                        threatIntelligenceProvider.submitUrl(newRecord.getNormalizedUrl());
                newRecord.setVirusTotalAnalysisId(submission.providerAnalysisId());
                newRecord.setAnalysisStatus(submission.status());
                newRecord.setAnalysisSource(submission.source());
                return repository.save(newRecord);
            } catch (ThreatIntelligenceException ex) {
                markFailed(newRecord);
                repository.save(newRecord);
                throw ex;
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Retrieves the latest analysis state from the threat intelligence provider for the given
     * persisted record ID and updates the database record accordingly.
     *
     * <p>Records in terminal states ({@code COMPLETED} / {@code FAILED}) or still queued as
     * {@code PENDING} without a provider analysis ID yet are returned immediately without calling
     * the external provider.
     */
    public UrlAnalysisRecord refreshAnalysisStatus(UUID recordId) {
        UrlAnalysisRecord record = repository.findById(recordId)
                .orElseThrow(() -> new ResourceNotFoundException("URL analysis record not found."));

        if (record.getAnalysisStatus() == AnalysisStatus.COMPLETED
                || record.getAnalysisStatus() == AnalysisStatus.FAILED) {
            return record;
        }

        String providerAnalysisId = record.getVirusTotalAnalysisId();
        if (providerAnalysisId == null || providerAnalysisId.isBlank()) {
            if (record.getAnalysisStatus() == AnalysisStatus.PENDING
                    || record.getAnalysisStatus() == AnalysisStatus.ANALYZING) {
                // Background worker has not yet persisted the external analysis ID; remain in progress
                return record;
            }
            throw new InvalidRequestException("Analysis record does not have a provider analysis identifier.");
        }

        try {
            ThreatIntelligenceResult result = threatIntelligenceProvider.getAnalysis(providerAnalysisId);

            // Reload fresh version after external HTTP call
            UrlAnalysisRecord fresh = repository.findById(recordId).orElse(record);
            if (fresh.getAnalysisStatus() == AnalysisStatus.COMPLETED
                    || fresh.getAnalysisStatus() == AnalysisStatus.FAILED) {
                return fresh;
            }

            AnalysisStatus targetStatus = result.status() == AnalysisStatus.PENDING
                    ? AnalysisStatus.ANALYZING
                    : result.status();
            stateMachine.validateTransition(fresh.getAnalysisStatus(), targetStatus);
            fresh.setAnalysisStatus(targetStatus);

            if (result.isCompleted()) {
                Instant analyzedAt = result.analyzedAt() != null ? result.analyzedAt() : Instant.now();
                fresh.applyDetectionStats(result.detectionStats());
                fresh.setAnalyzedAt(analyzedAt);
                fresh.setCacheExpiresAt(analyzedAt.plus(urlAnalysisProperties.cacheTtl()));
            }

            return repository.save(fresh);
        } catch (ThreatIntelligenceException ex) {
            UrlAnalysisRecord fresh = repository.findById(recordId).orElse(record);
            if (fresh.getAnalysisStatus() != AnalysisStatus.COMPLETED) {
                markFailed(fresh);
                repository.save(fresh);
            }
            throw ex;
        }
    }

    /**
     * Looks up an existing provider URL report without submitting a new scan.
     */
    public Optional<ThreatIntelligenceResult> lookupExistingReport(String normalizedUrl) {
        return threatIntelligenceProvider.getUrlReport(normalizedUrl);
    }

    private ReentrantLock lockFor(String urlHash) {
        int index = Math.floorMod(urlHash.hashCode(), LOCK_STRIPES);
        return submissionLocks[index];
    }

    private boolean isReusableActive(UrlAnalysisRecord record, Instant now) {
        AnalysisStatus status = record.getAnalysisStatus();
        boolean inProgress = status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING;
        if (!inProgress) {
            return false;
        }
        Instant createdAt = record.getCreatedAt();
        if (createdAt == null) {
            return true;
        }
        return createdAt.plus(urlAnalysisProperties.pendingTimeout()).isAfter(now);
    }

    private boolean isReusableInProgress(UrlAnalysisRecord record, Instant now) {
        boolean hasProviderId = record.getVirusTotalAnalysisId() != null
                && !record.getVirusTotalAnalysisId().isBlank();
        return hasProviderId && isReusableActive(record, now);
    }

    private void markFailed(UrlAnalysisRecord record) {
        if (stateMachine.isValidTransition(record.getAnalysisStatus(), AnalysisStatus.FAILED)) {
            record.setAnalysisStatus(AnalysisStatus.FAILED);
        }
        record.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        record.setRiskLevel(RiskLevel.UNKNOWN);
        record.setCacheExpiresAt(Instant.now().plus(urlAnalysisProperties.failedCacheTtl()));
    }
}
