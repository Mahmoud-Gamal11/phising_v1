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
import org.springframework.stereotype.Service;

/**
 * Coordinates the asynchronous threat intelligence lifecycle for {@link UrlAnalysisRecord}
 * entities using the provider-agnostic {@link ThreatIntelligenceProvider} port.
 *
 * <p>Hardening guarantees:
 * <ul>
 *   <li>Database connections are NOT held open across external HTTP calls (no outer
 *       {@code @Transactional} wrapping network I/O).</li>
 *   <li>Uses a fixed-size striped in-process {@link ReentrantLock} keyed by {@code urlHash} to
 *       prevent concurrent duplicate submissions for the same URL within a single JVM instance.
 *       (Multi-instance deployments would require a database unique partial index or distributed
 *       lock in a future phase.)</li>
 *   <li>Reuses an existing non-stale in-progress ({@code PENDING} / {@code ANALYZING}) record for
 *       the same URL hash instead of submitting duplicate provider scans. Stale pending records
 *       older than {@code pendingTimeout} are not reused indefinitely.</li>
 *   <li>Explicitly separates {@link AnalysisStatus#COMPLETED} cache lookups from
 *       {@link AnalysisStatus#FAILED} cooldown lookups; failed records are never treated as
 *       completed or {@link DecisionStatus#SAFE}.</li>
 *   <li>Does not apply arbitrary detection thresholds on completion; {@code decisionStatus} and
 *       {@code riskLevel} remain unset until a confirmed verdict policy is implemented.</li>
 * </ul>
 */
@Service
public class UrlThreatIntelligenceOrchestrator {

    private static final int LOCK_STRIPES = 64;

    private final ThreatIntelligenceProvider threatIntelligenceProvider;
    private final UrlAnalysisRecordRepository repository;
    private final UrlAnalysisProperties urlAnalysisProperties;
    private final ReentrantLock[] submissionLocks;

    public UrlThreatIntelligenceOrchestrator(
            ThreatIntelligenceProvider threatIntelligenceProvider,
            UrlAnalysisRecordRepository repository,
            UrlAnalysisProperties urlAnalysisProperties
    ) {
        this.threatIntelligenceProvider = threatIntelligenceProvider;
        this.repository = repository;
        this.urlAnalysisProperties = urlAnalysisProperties;
        this.submissionLocks = new ReentrantLock[LOCK_STRIPES];
        for (int i = 0; i < LOCK_STRIPES; i++) {
            this.submissionLocks[i] = new ReentrantLock();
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
     * the given URL hash, allowing callers to inspect recent provider failures without confusing
     * them with completed or safe analyses.
     */
    public Optional<UrlAnalysisRecord> findActiveFailedRecord(String urlHash) {
        return repository.findFirstByUrlHashAndAnalysisStatusAndCacheExpiresAtAfterOrderByUpdatedAtDesc(
                urlHash,
                AnalysisStatus.FAILED,
                Instant.now()
        );
    }

    /**
     * Reuses an existing non-stale active analysis for the same URL hash if present, or submits
     * the URL to the configured threat intelligence provider and persists the returned analysis ID.
     *
     * @param newRecord a new (unsaved) or pending analysis record
     * @return the reused active record or the newly persisted submitted record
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
     * <p>Records already in terminal states ({@link AnalysisStatus#COMPLETED} or
     * {@link AnalysisStatus#FAILED}) are returned immediately without calling the provider.
     *
     * @param recordId identifier of the persisted {@link UrlAnalysisRecord}
     * @return the updated analysis record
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
            throw new InvalidRequestException("Analysis record does not have a provider analysis identifier.");
        }

        try {
            ThreatIntelligenceResult result = threatIntelligenceProvider.getAnalysis(providerAnalysisId);
            record.setAnalysisStatus(result.status());

            if (result.isCompleted()) {
                Instant analyzedAt = result.analyzedAt() != null ? result.analyzedAt() : Instant.now();
                record.applyDetectionStats(result.detectionStats());
                record.setAnalyzedAt(analyzedAt);
                record.setCacheExpiresAt(analyzedAt.plus(urlAnalysisProperties.cacheTtl()));
                // Intentionally leave decisionStatus and riskLevel unset until a confirmed
                // VerdictPolicy is introduced (do not assume malicious == 0 implies SAFE).
            }

            return repository.save(record);
        } catch (ThreatIntelligenceException ex) {
            markFailed(record);
            repository.save(record);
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

    private boolean isReusableInProgress(UrlAnalysisRecord record, Instant now) {
        AnalysisStatus status = record.getAnalysisStatus();
        boolean inProgress = status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING;
        boolean hasProviderId = record.getVirusTotalAnalysisId() != null
                && !record.getVirusTotalAnalysisId().isBlank();
        if (!inProgress || !hasProviderId) {
            return false;
        }
        Instant createdAt = record.getCreatedAt();
        if (createdAt == null) {
            return true;
        }
        return createdAt.plus(urlAnalysisProperties.pendingTimeout()).isAfter(now);
    }

    private void markFailed(UrlAnalysisRecord record) {
        record.setAnalysisStatus(AnalysisStatus.FAILED);
        record.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        record.setRiskLevel(RiskLevel.UNKNOWN);
        record.setCacheExpiresAt(Instant.now().plus(urlAnalysisProperties.failedCacheTtl()));
    }
}
