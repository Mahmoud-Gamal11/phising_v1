package com.phishbust.url.repository;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.model.DetectionStats;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.test.context.ActiveProfiles;

@DataJpaTest
@ActiveProfiles("test")
class UrlAnalysisRecordRepositoryTest {

    @Autowired
    private UrlAnalysisRecordRepository repository;

    @Test
    void persistsAndQueriesUrlAnalysisRecordByHashAndCacheWindow() {
        String hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        Instant now = Instant.now();

        UrlAnalysisRecord record = new UrlAnalysisRecord(
                "https://Example.com/login?ref=1",
                "https://example.com/login?ref=1",
                hash,
                AnalysisStatus.COMPLETED,
                AnalysisSource.VIRUSTOTAL
        );
        record.setVirusTotalAnalysisId("vt-analysis-123");
        record.setDecisionStatus(DecisionStatus.SAFE);
        record.setRiskLevel(RiskLevel.LOW);
        record.applyDetectionStats(new DetectionStats(0, 0, 72, 10, 0, 82));
        record.setAnalyzedAt(now);
        record.setCacheExpiresAt(now.plus(24, ChronoUnit.HOURS));

        UrlAnalysisRecord saved = repository.saveAndFlush(record);

        assertThat(saved.getId()).isNotNull();
        assertThat(saved.getCreatedAt()).isNotNull();
        assertThat(saved.getUpdatedAt()).isNotNull();

        Optional<UrlAnalysisRecord> cached = repository
                .findFirstByUrlHashAndCacheExpiresAtAfterOrderByAnalyzedAtDesc(hash, now);
        assertThat(cached).isPresent();
        assertThat(cached.get().getDecisionStatus()).isEqualTo(DecisionStatus.SAFE);
        assertThat(cached.get().getDetectionStats().harmlessCount()).isEqualTo(72);

        Optional<UrlAnalysisRecord> byVtId = repository.findByVirusTotalAnalysisId("vt-analysis-123");
        assertThat(byVtId).isPresent();
        assertThat(byVtId.get().getId()).isEqualTo(saved.getId());
    }

    @Test
    void separatesCompletedCacheFromFailedCooldownRecords() {
        String hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        Instant now = Instant.now();

        UrlAnalysisRecord failed = new UrlAnalysisRecord(
                "https://failed.example.test",
                "https://failed.example.test",
                hash,
                AnalysisStatus.FAILED,
                AnalysisSource.VIRUSTOTAL
        );
        failed.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        failed.setRiskLevel(RiskLevel.UNKNOWN);
        failed.setCacheExpiresAt(now.plus(15, ChronoUnit.MINUTES));
        repository.saveAndFlush(failed);

        Optional<UrlAnalysisRecord> completedCache = repository
                .findFirstByUrlHashAndAnalysisStatusAndCacheExpiresAtAfterOrderByAnalyzedAtDesc(
                        hash,
                        AnalysisStatus.COMPLETED,
                        now
                );
        assertThat(completedCache).isEmpty();

        Optional<UrlAnalysisRecord> failedCooldown = repository
                .findFirstByUrlHashAndAnalysisStatusAndCacheExpiresAtAfterOrderByUpdatedAtDesc(
                        hash,
                        AnalysisStatus.FAILED,
                        now
                );
        assertThat(failedCooldown).isPresent();
        assertThat(failedCooldown.get().getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
    }
}
