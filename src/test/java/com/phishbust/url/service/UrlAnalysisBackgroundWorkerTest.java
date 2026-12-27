package com.phishbust.url.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.config.AiIntegrationProperties;
import com.phishbust.config.AsyncAnalysisProperties;
import com.phishbust.config.AsyncExecutionConfig;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.config.UrlAnalysisProperties;
import com.phishbust.config.VerdictPolicyProperties;
import com.phishbust.integration.ai.AiAnalysisService;
import com.phishbust.integration.ai.AiEvidenceMapper;
import com.phishbust.integration.ai.NoOpAiAnalysisProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.lexical.LexicalAnalysisEngine;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import com.phishbust.url.verdict.LexicalEvidenceEvaluator;
import com.phishbust.url.verdict.MultiSignalVerdictPolicy;
import com.phishbust.url.verdict.VirusTotalEvidenceEvaluator;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.test.util.ReflectionTestUtils;

class UrlAnalysisBackgroundWorkerTest {

    @Test
    void handlesExecutorQueueSaturationByPersistingFailedCouldNotVerify() throws Exception {
        // Real bounded executor: 1 thread + 1 queue slot => 3rd simultaneous task is deterministically rejected
        ThreadPoolTaskExecutor boundedExecutor = new AsyncExecutionConfig().urlAnalysisTaskExecutor(
                new AsyncAnalysisProperties(1, 1, 1, "test-sat-", 5)
        );

        CountDownLatch workerStarted = new CountDownLatch(1);
        CountDownLatch releaseWorker = new CountDownLatch(1);
        UrlThreatIntelligenceOrchestrator orchestrator = mock(UrlThreatIntelligenceOrchestrator.class);
        UrlAnalysisRecordRepository repository = mock(UrlAnalysisRecordRepository.class);

        UUID id1 = UUID.randomUUID();
        UUID id2 = UUID.randomUUID();
        UUID id3 = UUID.randomUUID();

        UrlAnalysisRecord rec3 = new UrlAnalysisRecord(
                "https://sat3.test", "https://sat3.test", "h3", AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL);
        ReflectionTestUtils.setField(rec3, "id", id3);
        when(repository.findById(id3)).thenReturn(Optional.of(rec3));
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        when(orchestrator.submitPersistedRecord(id1)).thenAnswer(inv -> {
            workerStarted.countDown();
            releaseWorker.await(5, TimeUnit.SECONDS);
            return null;
        });

        UrlAnalysisBackgroundWorker worker = createWorker(boundedExecutor, orchestrator, repository);
        try {
            assertThat(worker.dispatch(new UrlAnalysisBackgroundTask(id1, "https://sat1.test", "h1"))).isTrue();
            assertThat(workerStarted.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(worker.dispatch(new UrlAnalysisBackgroundTask(id2, "https://sat2.test", "h2"))).isTrue();

            // 3rd task exceeds maxPoolSize(1) + queueCapacity(1) => rejected safely
            boolean thirdDispatched = worker.dispatch(new UrlAnalysisBackgroundTask(id3, "https://sat3.test", "h3"));
            assertThat(thirdDispatched).isFalse();
            assertThat(rec3.getAnalysisStatus()).isEqualTo(AnalysisStatus.FAILED);
            assertThat(rec3.getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
            assertThat(rec3.getRiskLevel()).isEqualTo(RiskLevel.UNKNOWN);
        } finally {
            releaseWorker.countDown();
            boundedExecutor.shutdown();
        }
    }

    @Test
    void persistsSafeFailedVerdictWhenBackgroundProviderSubmissionFails() {
        Executor directExecutor = Runnable::run;
        UrlThreatIntelligenceOrchestrator orchestrator = mock(UrlThreatIntelligenceOrchestrator.class);
        UrlAnalysisRecordRepository repository = mock(UrlAnalysisRecordRepository.class);

        UUID id = UUID.randomUUID();
        UrlAnalysisRecord failedRecord = new UrlAnalysisRecord(
                "https://fail-bg.test", "https://fail-bg.test", "hash-fail",
                AnalysisStatus.FAILED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(failedRecord, "id", id);

        when(orchestrator.submitPersistedRecord(id)).thenThrow(
                new ThreatIntelligenceException(AnalysisSource.VIRUSTOTAL, ThreatIntelligenceErrorCode.RATE_LIMITED, "429")
        );
        when(repository.findById(id)).thenReturn(Optional.of(failedRecord));
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisBackgroundWorker worker = createWorker(directExecutor, orchestrator, repository);
        worker.dispatch(new UrlAnalysisBackgroundTask(id, "https://fail-bg.test", "hash-fail"));

        assertThat(failedRecord.getAnalysisStatus()).isEqualTo(AnalysisStatus.FAILED);
        assertThat(failedRecord.getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(failedRecord.getDecisionStatus()).isNotEqualTo(DecisionStatus.SAFE);
        assertThat(failedRecord.getRiskLevel()).isEqualTo(RiskLevel.UNKNOWN);
        assertThat(failedRecord.getVerdictPolicyVersion()).isEqualTo(MultiSignalVerdictPolicy.POLICY_VERSION);
    }

    @Test
    void concurrentSubmissionsCreateOnlyOneActiveRecordAndScheduleOnlyOneBackgroundExecution() throws Exception {
        String url = "https://concurrent-async.test/login";
        String hash = "hash-concurrent-async";

        UrlAnalysisRecordRepository repository = mock(UrlAnalysisRecordRepository.class);
        ThreatIntelligenceProvider provider = mock(ThreatIntelligenceProvider.class);
        AtomicReference<UrlAnalysisRecord> stored = new AtomicReference<>();
        AtomicInteger saveCount = new AtomicInteger();

        when(repository.findFirstByUrlHashOrderByCreatedAtDesc(hash))
                .thenAnswer(inv -> Optional.ofNullable(stored.get()));
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> {
            UrlAnalysisRecord rec = inv.getArgument(0);
            if (rec.getId() == null) {
                ReflectionTestUtils.setField(rec, "id", UUID.randomUUID());
                ReflectionTestUtils.setField(rec, "createdAt", Instant.now());
            }
            stored.set(rec);
            saveCount.incrementAndGet();
            return rec;
        });
        when(repository.findById(any())).thenAnswer(inv -> Optional.ofNullable(stored.get()));
        when(provider.submitUrl(url)).thenReturn(
                new ThreatIntelligenceSubmission(AnalysisSource.VIRUSTOTAL, "vt-once-1", AnalysisStatus.PENDING, Instant.now())
        );

        UrlAnalysisProperties urlProps = new UrlAnalysisProperties(
                Duration.ofHours(24), Duration.ofMinutes(15), Duration.ofMinutes(10), 2048
        );
        UrlThreatIntelligenceOrchestrator orchestrator = new UrlThreatIntelligenceOrchestrator(
                provider, repository, urlProps, new AnalysisStateMachine()
        );

        AtomicInteger scheduledTasks = new AtomicInteger();
        Executor countingExecutor = task -> {
            scheduledTasks.incrementAndGet();
            task.run();
        };
        UrlAnalysisBackgroundWorker worker = createWorker(countingExecutor, orchestrator, repository);

        int threads = 10;
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        ExecutorService callers = Executors.newFixedThreadPool(threads);
        try {
            for (int i = 0; i < threads; i++) {
                callers.submit(() -> {
                    ready.countDown();
                    try {
                        start.await();
                        UrlAnalysisRecord candidate = new UrlAnalysisRecord(
                                url, url, hash, AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL
                        );
                        UrlThreatIntelligenceOrchestrator.PendingRegistration reg =
                                orchestrator.registerOrReusePending(candidate);
                        if (!reg.reused()) {
                            worker.dispatch(new UrlAnalysisBackgroundTask(reg.record().getId(), url, hash));
                        }
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            assertThat(done.await(5, TimeUnit.SECONDS)).isTrue();
        } finally {
            callers.shutdownNow();
        }

        assertThat(scheduledTasks.get()).isEqualTo(1);
        verify(provider, times(1)).submitUrl(url);
        assertThat(stored.get().getVirusTotalAnalysisId()).isEqualTo("vt-once-1");
        assertThat(stored.get().getAnalysisStatus()).isEqualTo(AnalysisStatus.ANALYZING);
    }

    @Test
    void handlesDirectTaskRejectedExceptionSafely() {
        Executor rejectingExecutor = task -> {
            throw new TaskRejectedException("Rejected");
        };
        UrlThreatIntelligenceOrchestrator orchestrator = mock(UrlThreatIntelligenceOrchestrator.class);
        UrlAnalysisRecordRepository repository = mock(UrlAnalysisRecordRepository.class);
        UUID id = UUID.randomUUID();
        UrlAnalysisRecord rec = new UrlAnalysisRecord(
                "https://rej.test", "https://rej.test", "h-rej", AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(rec, "id", id);
        when(repository.findById(id)).thenReturn(Optional.of(rec));
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisBackgroundWorker worker = createWorker(rejectingExecutor, orchestrator, repository);
        assertThat(worker.dispatch(new UrlAnalysisBackgroundTask(id, "https://rej.test", "h-rej"))).isFalse();
        assertThat(rec.getAnalysisStatus()).isEqualTo(AnalysisStatus.FAILED);
        assertThat(rec.getDecisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
    }

    private UrlAnalysisBackgroundWorker createWorker(
            Executor executor,
            UrlThreatIntelligenceOrchestrator orchestrator,
            UrlAnalysisRecordRepository repository
    ) {
        LexicalAnalysisProperties lexProps = LexicalAnalysisProperties.defaults();
        UrlAnalysisProperties urlProps = new UrlAnalysisProperties(
                Duration.ofHours(24), Duration.ofMinutes(15), Duration.ofMinutes(10), 2048
        );
        VerdictPolicyProperties verdictProps = VerdictPolicyProperties.defaults();
        AiIntegrationProperties aiProps = AiIntegrationProperties.disabledDefaults();
        return new UrlAnalysisBackgroundWorker(
                executor,
                orchestrator,
                repository,
                new LexicalAnalysisEngine(List.of(), lexProps),
                lexProps,
                new AiAnalysisService(aiProps, new NoOpAiAnalysisProvider(), new AiEvidenceMapper(aiProps)),
                new MultiSignalVerdictPolicy(
                        new VirusTotalEvidenceEvaluator(verdictProps),
                        new LexicalEvidenceEvaluator(),
                        verdictProps
                ),
                urlProps,
                new AnalysisStateMachine()
        );
    }
}
