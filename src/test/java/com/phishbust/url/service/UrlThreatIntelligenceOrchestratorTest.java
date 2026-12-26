package com.phishbust.url.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.config.UrlAnalysisProperties;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceResult;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class UrlThreatIntelligenceOrchestratorTest {

    private ThreatIntelligenceProvider provider;
    private UrlAnalysisRecordRepository repository;
    private UrlThreatIntelligenceOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        provider = mock(ThreatIntelligenceProvider.class);
        repository = mock(UrlAnalysisRecordRepository.class);
        UrlAnalysisProperties properties = new UrlAnalysisProperties(
                Duration.ofHours(24),
                Duration.ofMinutes(15),
                Duration.ofMinutes(10),
                2048
        );
        orchestrator = new UrlThreatIntelligenceOrchestrator(provider, repository, properties);
    }

    @Test
    void reusesExistingInProgressAnalysisWithoutResubmitting() {
        UrlAnalysisRecord active = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-1",
                AnalysisStatus.ANALYZING,
                AnalysisSource.VIRUSTOTAL
        );
        active.setVirusTotalAnalysisId("vt-existing-1");
        ReflectionTestUtils.setField(active, "createdAt", Instant.now().minusSeconds(30));

        UrlAnalysisRecord incoming = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-1",
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );

        when(repository.findFirstByUrlHashOrderByCreatedAtDesc("hash-1")).thenReturn(Optional.of(active));

        UrlAnalysisRecord result = orchestrator.submitOrReuseAnalysis(incoming);

        assertThat(result).isSameAs(active);
        verifyNoInteractions(provider);
    }

    @Test
    void doesNotReuseStalePendingRecordBeyondPendingTimeout() {
        UrlAnalysisRecord stale = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-stale",
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );
        stale.setVirusTotalAnalysisId("vt-stale-1");
        ReflectionTestUtils.setField(stale, "createdAt", Instant.now().minus(Duration.ofMinutes(20)));

        UrlAnalysisRecord incoming = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-stale",
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );

        when(repository.findFirstByUrlHashOrderByCreatedAtDesc("hash-stale")).thenReturn(Optional.of(stale));
        when(provider.submitUrl("https://example.test")).thenReturn(
                new ThreatIntelligenceSubmission(AnalysisSource.VIRUSTOTAL, "vt-fresh-2", AnalysisStatus.PENDING, Instant.now())
        );
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisRecord saved = orchestrator.submitOrReuseAnalysis(incoming);

        assertThat(saved.getVirusTotalAnalysisId()).isEqualTo("vt-fresh-2");
        verify(provider, times(1)).submitUrl("https://example.test");
    }

    @Test
    void preventsDuplicateSubmissionsUnderConcurrentRequestsForSameUrlHash() throws Exception {
        String hash = "hash-concurrent";
        AtomicReference<UrlAnalysisRecord> stored = new AtomicReference<>();

        when(repository.findFirstByUrlHashOrderByCreatedAtDesc(hash))
                .thenAnswer(inv -> Optional.ofNullable(stored.get()));
        when(provider.submitUrl("https://concurrent.example.test")).thenAnswer(inv -> {
            Thread.sleep(100);
            return new ThreatIntelligenceSubmission(
                    AnalysisSource.VIRUSTOTAL,
                    "vt-concurrent-1",
                    AnalysisStatus.PENDING,
                    Instant.now()
            );
        });
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> {
            UrlAnalysisRecord rec = inv.getArgument(0);
            ReflectionTestUtils.setField(rec, "createdAt", Instant.now());
            stored.set(rec);
            return rec;
        });

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<UrlAnalysisRecord> f1 = executor.submit(() -> {
                UrlAnalysisRecord r = new UrlAnalysisRecord(
                        "https://concurrent.example.test",
                        "https://concurrent.example.test",
                        hash,
                        AnalysisStatus.PENDING,
                        AnalysisSource.VIRUSTOTAL
                );
                ready.countDown();
                start.await();
                return orchestrator.submitOrReuseAnalysis(r);
            });
            Future<UrlAnalysisRecord> f2 = executor.submit(() -> {
                UrlAnalysisRecord r = new UrlAnalysisRecord(
                        "https://concurrent.example.test",
                        "https://concurrent.example.test",
                        hash,
                        AnalysisStatus.PENDING,
                        AnalysisSource.VIRUSTOTAL
                );
                ready.countDown();
                start.await();
                return orchestrator.submitOrReuseAnalysis(r);
            });

            ready.await();
            start.countDown();

            UrlAnalysisRecord r1 = f1.get();
            UrlAnalysisRecord r2 = f2.get();

            assertThat(r1.getVirusTotalAnalysisId()).isEqualTo("vt-concurrent-1");
            assertThat(r2.getVirusTotalAnalysisId()).isEqualTo("vt-concurrent-1");
            verify(provider, times(1)).submitUrl("https://concurrent.example.test");
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void submitsNewUrlAndPersistsProviderAnalysisId() {
        UrlAnalysisRecord incoming = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-2",
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );
        when(repository.findFirstByUrlHashOrderByCreatedAtDesc("hash-2")).thenReturn(Optional.empty());
        when(provider.submitUrl("https://example.test")).thenReturn(
                new ThreatIntelligenceSubmission(AnalysisSource.VIRUSTOTAL, "vt-new-42", AnalysisStatus.PENDING, Instant.now())
        );
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisRecord saved = orchestrator.submitOrReuseAnalysis(incoming);

        assertThat(saved.getVirusTotalAnalysisId()).isEqualTo("vt-new-42");
        assertThat(saved.getAnalysisStatus()).isEqualTo(AnalysisStatus.PENDING);
        verify(repository).save(incoming);
    }

    @Test
    void refreshesCompletedAnalysisStatsWithoutInventingSafeVerdict() {
        UUID recordId = UUID.randomUUID();
        UrlAnalysisRecord record = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-3",
                AnalysisStatus.PENDING,
                AnalysisSource.VIRUSTOTAL
        );
        record.setVirusTotalAnalysisId("vt-done-7");

        when(repository.findById(recordId)).thenReturn(Optional.of(record));
        when(provider.getAnalysis("vt-done-7")).thenReturn(
                new ThreatIntelligenceResult(
                        AnalysisSource.VIRUSTOTAL,
                        "vt-done-7",
                        AnalysisStatus.COMPLETED,
                        new DetectionStats(0, 0, 70, 8, 0, 78),
                        Instant.ofEpochSecond(1735000000L)
                )
        );
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisRecord updated = orchestrator.refreshAnalysisStatus(recordId);

        assertThat(updated.getAnalysisStatus()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(updated.getDetectionStats().harmlessCount()).isEqualTo(70);
        assertThat(updated.getDetectionStats().totalEngines()).isEqualTo(78);
        assertThat(updated.getDecisionStatus()).isNull();
        assertThat(updated.getRiskLevel()).isNull();
        assertThat(updated.getCacheExpiresAt()).isNotNull();
    }

    @Test
    void doesNotCallProviderWhenRefreshingTerminalFailedRecord() {
        UUID recordId = UUID.randomUUID();
        UrlAnalysisRecord failedRecord = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-terminal-fail",
                AnalysisStatus.FAILED,
                AnalysisSource.VIRUSTOTAL
        );
        failedRecord.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        failedRecord.setRiskLevel(RiskLevel.UNKNOWN);

        when(repository.findById(recordId)).thenReturn(Optional.of(failedRecord));

        UrlAnalysisRecord result = orchestrator.refreshAnalysisStatus(recordId);

        assertThat(result).isSameAs(failedRecord);
        assertThat(result.getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        verifyNoInteractions(provider);
    }

    @Test
    void marksRecordFailedAndCouldNotVerifyOnProviderFailureNeverSafe() {
        UUID recordId = UUID.randomUUID();
        UrlAnalysisRecord record = new UrlAnalysisRecord(
                "https://example.test",
                "https://example.test",
                "hash-4",
                AnalysisStatus.ANALYZING,
                AnalysisSource.VIRUSTOTAL
        );
        record.setVirusTotalAnalysisId("vt-fail-9");

        when(repository.findById(recordId)).thenReturn(Optional.of(record));
        when(provider.getAnalysis("vt-fail-9")).thenThrow(
                new ThreatIntelligenceException(
                        AnalysisSource.VIRUSTOTAL,
                        ThreatIntelligenceErrorCode.RATE_LIMITED,
                        "Rate limit exceeded"
                )
        );
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        assertThatThrownBy(() -> orchestrator.refreshAnalysisStatus(recordId))
                .isInstanceOf(ThreatIntelligenceException.class);

        assertThat(record.getAnalysisStatus()).isEqualTo(AnalysisStatus.FAILED);
        assertThat(record.getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(record.getDecisionStatus()).isNotEqualTo(DecisionStatus.SAFE);
        assertThat(record.getRiskLevel()).isEqualTo(RiskLevel.UNKNOWN);
        verify(repository).save(record);
    }
}
