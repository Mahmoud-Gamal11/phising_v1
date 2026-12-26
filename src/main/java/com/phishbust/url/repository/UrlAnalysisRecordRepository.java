package com.phishbust.url.repository;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Persistence repository for {@link UrlAnalysisRecord} entities.
 */
public interface UrlAnalysisRecordRepository extends JpaRepository<UrlAnalysisRecord, UUID> {

    /**
     * Finds the most recently created analysis record for a normalized URL hash.
     *
     * @param urlHash SHA-256 hex digest of the normalized URL
     * @return the latest matching record, if present
     */
    Optional<UrlAnalysisRecord> findFirstByUrlHashOrderByCreatedAtDesc(String urlHash);

    /**
     * Finds the most recently analyzed non-expired cached record for a normalized URL hash.
     *
     * @param urlHash SHA-256 hex digest of the normalized URL
     * @param now current reference timestamp
     * @return an active cached record, if present
     */
    Optional<UrlAnalysisRecord> findFirstByUrlHashAndCacheExpiresAtAfterOrderByAnalyzedAtDesc(
            String urlHash,
            Instant now
    );

    /**
     * Finds the most recently analyzed non-expired record with a specific {@link AnalysisStatus}
     * (for example, {@link AnalysisStatus#COMPLETED}) so failed records are never confused with
     * completed cache entries.
     */
    Optional<UrlAnalysisRecord> findFirstByUrlHashAndAnalysisStatusAndCacheExpiresAtAfterOrderByAnalyzedAtDesc(
            String urlHash,
            AnalysisStatus analysisStatus,
            Instant now
    );

    /**
     * Finds the most recently updated non-expired record with a specific {@link AnalysisStatus}
     * (used to inspect active {@link AnalysisStatus#FAILED} cooldown entries).
     */
    Optional<UrlAnalysisRecord> findFirstByUrlHashAndAnalysisStatusAndCacheExpiresAtAfterOrderByUpdatedAtDesc(
            String urlHash,
            AnalysisStatus analysisStatus,
            Instant now
    );

    /**
     * Finds an analysis record by its external VirusTotal analysis identifier.
     *
     * @param virusTotalAnalysisId external VirusTotal analysis identifier
     * @return the matching record, if present
     */
    Optional<UrlAnalysisRecord> findByVirusTotalAnalysisId(String virusTotalAnalysisId);
}
