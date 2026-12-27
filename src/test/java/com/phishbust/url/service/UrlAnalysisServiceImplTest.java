package com.phishbust.url.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.common.exception.ResourceNotFoundException;
import com.phishbust.config.AiIntegrationProperties;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.config.UrlAnalysisProperties;
import com.phishbust.config.VerdictPolicyProperties;
import com.phishbust.config.VirusTotalProperties;
import com.phishbust.integration.ai.AiAnalysisProvider;
import com.phishbust.integration.ai.AiAnalysisResult;
import com.phishbust.integration.ai.AiAnalysisService;
import com.phishbust.integration.ai.AiErrorCode;
import com.phishbust.integration.ai.AiEvidenceMapper;
import com.phishbust.integration.ai.AiIntegrationException;
import com.phishbust.integration.ai.AiPredictionLabel;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.enums.AnalysisResolution;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.lexical.LexicalAnalysisEngine;
import com.phishbust.url.lexical.extractor.IpAddressHostExtractor;
import com.phishbust.url.lexical.extractor.SuspiciousKeywordExtractor;
import com.phishbust.url.mapper.UrlAnalysisMapper;
import com.phishbust.url.repository.UrlAnalysisRecordRepository;
import com.phishbust.url.verdict.LexicalEvidenceEvaluator;
import com.phishbust.url.verdict.MultiSignalVerdictPolicy;
import com.phishbust.url.verdict.VirusTotalEvidenceEvaluator;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class UrlAnalysisServiceImplTest {

    private UrlThreatIntelligenceOrchestrator orchestrator;
    private UrlAnalysisBackgroundWorker backgroundWorker;
    private UrlAnalysisRecordRepository repository;
    private AiAnalysisService aiAnalysisService;
    private UrlAnalysisServiceImpl service;

    @BeforeEach
    void setUp() {
        UrlAnalysisProperties urlProps = new UrlAnalysisProperties(
                Duration.ofHours(24), Duration.ofMinutes(15), Duration.ofMinutes(10), 2048
        );
        VirusTotalProperties vtProps = new VirusTotalProperties(
                true, "https://www.virustotal.com/api/v3", "test-key",
                Duration.ofSeconds(5), Duration.ofSeconds(15), Duration.ofSeconds(5),
                6, 1, Duration.ofMillis(500)
        );
        LexicalAnalysisProperties lexicalProps = LexicalAnalysisProperties.defaults();
        LexicalAnalysisEngine lexicalEngine = new LexicalAnalysisEngine(
                List.of(new IpAddressHostExtractor(), new SuspiciousKeywordExtractor(lexicalProps)),
                lexicalProps
        );
        VerdictPolicyProperties verdictProps = VerdictPolicyProperties.defaults();
        VerdictPolicy multiSignalPolicy = new MultiSignalVerdictPolicy(
                new VirusTotalEvidenceEvaluator(verdictProps),
                new LexicalEvidenceEvaluator(),
                verdictProps
        );

        orchestrator = mock(UrlThreatIntelligenceOrchestrator.class);
        backgroundWorker = mock(UrlAnalysisBackgroundWorker.class);
        repository = mock(UrlAnalysisRecordRepository.class);
        aiAnalysisService = mock(AiAnalysisService.class);
        when(aiAnalysisService.evaluateUrl(any(), any(), any())).thenReturn(Optional.empty());
        when(backgroundWorker.dispatch(any())).thenReturn(true);
        service = new UrlAnalysisServiceImpl(
                new UrlValidator(urlProps),
                new UrlNormalizer(),
                new UrlHasher(),
                orchestrator,
                backgroundWorker,
                repository,
                new UrlAnalysisMapper(),
                multiSignalPolicy,
                vtProps,
                lexicalEngine,
                lexicalProps,
                aiAnalysisService
        );
    }

    @Test
    void returnsCompletedCacheHitAndReevaluatesWhenLegacyPolicyVersionDiffersWithoutChangingTimestamps() {
        Instant originalAnalyzedAt = Instant.now().minus(Duration.ofHours(1));
        Instant originalExpiresAt = Instant.now().plus(Duration.ofHours(12));

        UrlAnalysisRecord cached = new UrlAnalysisRecord(
                "https://clean-site.test/about", "https://clean-site.test/about", "hash",
                AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(cached, "id", UUID.randomUUID());
        cached.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        cached.setRiskLevel(RiskLevel.UNKNOWN);
        cached.setVerdictPolicyVersion("v1-conservative");
        cached.applyDetectionStats(new DetectionStats(0, 0, 70, 5, 0, 75));
        cached.setAnalyzedAt(originalAnalyzedAt);
        cached.setCacheExpiresAt(originalExpiresAt);

        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.of(cached));
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisResult result = service.analyzeUrl("HTTPS://CLEAN-SITE.TEST/about");

        assertThat(result.resolution()).isEqualTo(AnalysisResolution.CACHE_HIT);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.SAFE);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.LOW);
        assertThat(result.verdictPolicyVersion()).isEqualTo(MultiSignalVerdictPolicy.POLICY_VERSION);
        assertThat(result.analyzedAt()).isEqualTo(originalAnalyzedAt);
        assertThat(result.cacheExpiresAt()).isEqualTo(originalExpiresAt);
        verify(repository).save(cached);
        verify(orchestrator, never()).submitOrReuseAnalysis(any());
        // Policy reevaluation on cached record must not trigger duplicate AI inference
        verify(aiAnalysisService, never()).evaluateUrl(any(), any(), any());
    }

    @Test
    void legacyCompletedRecordWithMissingAnalyzedAtTimestampCannotBeReevaluatedAsSafeAndDoesNotResubmit() {
        Instant originalExpiresAt = Instant.now().plus(Duration.ofHours(12));

        UrlAnalysisRecord legacyRecord = new UrlAnalysisRecord(
                "https://legacy-clean.test/about", "https://legacy-clean.test/about", "hash",
                AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(legacyRecord, "id", UUID.randomUUID());
        legacyRecord.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        legacyRecord.setRiskLevel(RiskLevel.UNKNOWN);
        legacyRecord.setVerdictPolicyVersion(null); // legacy pre-V2 row
        legacyRecord.applyDetectionStats(new DetectionStats(0, 0, 70, 5, 0, 75));
        legacyRecord.setAnalyzedAt(null); // missing timestamp
        legacyRecord.setCacheExpiresAt(originalExpiresAt);

        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.of(legacyRecord));
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisResult result = service.analyzeUrl("https://legacy-clean.test/about");

        assertThat(result.resolution()).isEqualTo(AnalysisResolution.CACHE_HIT);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(result.decisionStatus()).isNotEqualTo(DecisionStatus.SAFE);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);
        assertThat(result.analyzedAt()).isNull();
        assertThat(result.cacheExpiresAt()).isEqualTo(originalExpiresAt);
        assertThat(result.verdictPolicyVersion()).isEqualTo(MultiSignalVerdictPolicy.POLICY_VERSION);
        verify(orchestrator, never()).submitOrReuseAnalysis(any());
    }

    @Test
    void doesNotPersistAgainWhenCachedRecordAlreadyMatchesCurrentPolicyVersion() {
        UrlAnalysisRecord cached = new UrlAnalysisRecord(
                "https://phish.test/login", "https://phish.test/login", "hash",
                AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(cached, "id", UUID.randomUUID());
        cached.setDecisionStatus(DecisionStatus.DANGEROUS);
        cached.setRiskLevel(RiskLevel.HIGH);
        cached.setVerdictPolicyVersion(MultiSignalVerdictPolicy.POLICY_VERSION);
        cached.setVerdictEvaluatedAt(Instant.now().minusSeconds(30));
        cached.applyDetectionStats(new DetectionStats(3, 0, 60, 5, 0, 68));
        cached.setAnalyzedAt(Instant.now().minusSeconds(60));
        cached.setCacheExpiresAt(Instant.now().plus(Duration.ofHours(12)));

        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.of(cached));

        UrlAnalysisResult result = service.analyzeUrl("HTTPS://PHISH.TEST/login");

        assertThat(result.resolution()).isEqualTo(AnalysisResolution.CACHE_HIT);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(result.signals()).extracting(SecuritySignal::code)
                .contains(SuspiciousKeywordExtractor.SIGNAL_CODE);
        assertThat(result.verdictReasons()).isNotEmpty();
        verify(repository, never()).save(any());
    }

    @Test
    void returnsFailedCooldownWithoutResubmittingDuringCooldown() {
        UrlAnalysisRecord failed = new UrlAnalysisRecord(
                "https://cooldown.test", "https://cooldown.test", "hash",
                AnalysisStatus.FAILED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(failed, "id", UUID.randomUUID());
        failed.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        failed.setRiskLevel(RiskLevel.UNKNOWN);
        failed.setVerdictPolicyVersion(MultiSignalVerdictPolicy.POLICY_VERSION);
        failed.setCacheExpiresAt(Instant.now().plus(Duration.ofMinutes(10)));

        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.empty());
        when(orchestrator.findActiveFailedRecord(any())).thenReturn(Optional.of(failed));

        UrlAnalysisResult result = service.analyzeUrl("https://cooldown.test");

        assertThat(result.resolution()).isEqualTo(AnalysisResolution.FAILED_COOLDOWN);
        assertThat(result.analysisStatus()).isEqualTo(AnalysisStatus.FAILED);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(result.retryAfterSeconds()).isPositive();
    }

    @Test
    void reusesActivePendingAnalysisAndReturnsPendingReuseResolution() {
        UrlAnalysisRecord existing = new UrlAnalysisRecord(
                "https://pending.test", "https://pending.test", "hash",
                AnalysisStatus.ANALYZING, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(existing, "id", UUID.randomUUID());
        existing.setVirusTotalAnalysisId("vt-existing");

        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.empty());
        when(orchestrator.findActiveFailedRecord(any())).thenReturn(Optional.empty());
        when(orchestrator.registerOrReusePending(any())).thenReturn(
                new UrlThreatIntelligenceOrchestrator.PendingRegistration(existing, true)
        );

        UrlAnalysisResult result = service.analyzeUrl("https://pending.test");

        assertThat(result.resolution()).isEqualTo(AnalysisResolution.PENDING_REUSE);
        assertThat(result.analysisStatus()).isEqualTo(AnalysisStatus.ANALYZING);
        assertThat(result.retryAfterSeconds()).isEqualTo(5L);
        verify(backgroundWorker, never()).dispatch(any());
    }

    @Test
    void returnsFailedCouldNotVerifyWhenBackgroundExecutorRejectsTask() {
        UUID rejectedId = UUID.randomUUID();
        UrlAnalysisRecord pending = new UrlAnalysisRecord(
                "https://saturated.test", "https://saturated.test", "hash-sat",
                AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(pending, "id", rejectedId);

        UrlAnalysisRecord failed = new UrlAnalysisRecord(
                "https://saturated.test", "https://saturated.test", "hash-sat",
                AnalysisStatus.FAILED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(failed, "id", rejectedId);
        failed.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
        failed.setRiskLevel(RiskLevel.UNKNOWN);
        failed.setCacheExpiresAt(Instant.now().plus(Duration.ofMinutes(15)));

        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.empty());
        when(orchestrator.findActiveFailedRecord(any())).thenReturn(Optional.empty());
        when(orchestrator.registerOrReusePending(any())).thenReturn(
                new UrlThreatIntelligenceOrchestrator.PendingRegistration(pending, false)
        );
        when(backgroundWorker.dispatch(any())).thenReturn(false);
        when(repository.findById(rejectedId)).thenReturn(Optional.of(failed));

        UrlAnalysisResult result = service.analyzeUrl("https://saturated.test");

        assertThat(result.analysisStatus()).isEqualTo(AnalysisStatus.FAILED);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(result.decisionStatus()).isNotEqualTo(DecisionStatus.SAFE);
        assertThat(result.retryAfterSeconds()).isPositive();
    }

    @Test
    void throwsResourceNotFoundForUnknownAnalysisId() {
        UUID missing = UUID.randomUUID();
        when(repository.findById(missing)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.getAnalysisById(missing))
                .isInstanceOf(ResourceNotFoundException.class);
        verifyNoInteractions(orchestrator);
    }

    @Test
    void refreshesPendingRecordAndProducesConflictingSuspiciousVerdictForIpHostWithCleanVt() {
        UUID id = UUID.randomUUID();
        UrlAnalysisRecord pending = new UrlAnalysisRecord(
                "http://192.168.1.10/login", "http://192.168.1.10/login", "hash",
                AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(pending, "id", id);

        UrlAnalysisRecord completed = new UrlAnalysisRecord(
                "http://192.168.1.10/login", "http://192.168.1.10/login", "hash",
                AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(completed, "id", id);
        completed.applyDetectionStats(new DetectionStats(0, 0, 70, 5, 0, 75));
        completed.setAnalyzedAt(Instant.now().minusSeconds(30));

        when(repository.findById(id)).thenReturn(Optional.of(pending));
        when(orchestrator.refreshAnalysisStatus(id)).thenReturn(completed);
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisResult result = service.getAnalysisById(id);

        assertThat(result.analysisStatus()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.SUSPICIOUS);
        assertThat(result.riskLevel()).isEqualTo(RiskLevel.MEDIUM);
        assertThat(result.resolution()).isEqualTo(AnalysisResolution.RETRIEVED);
        assertThat(result.signals()).extracting(SecuritySignal::code)
                .containsExactly(IpAddressHostExtractor.SIGNAL_CODE, SuspiciousKeywordExtractor.SIGNAL_CODE);
        verify(orchestrator).refreshAnalysisStatus(id);
    }

    @Test
    void includesAiEvidenceAndDegradesSafelyWhenAiFailsOnRefresh() {
        UUID id = UUID.randomUUID();
        UrlAnalysisRecord pending = new UrlAnalysisRecord(
                "https://clean-ai.test/about", "https://clean-ai.test/about", "hash-ai",
                AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(pending, "id", id);

        UrlAnalysisRecord completed = new UrlAnalysisRecord(
                "https://clean-ai.test/about", "https://clean-ai.test/about", "hash-ai",
                AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(completed, "id", id);
        completed.applyDetectionStats(new DetectionStats(0, 0, 70, 5, 0, 75));
        completed.setAnalyzedAt(Instant.now().minusSeconds(30));

        AiIntegrationProperties aiProps = new AiIntegrationProperties(
                true, "https://ai.internal.test", Duration.ofSeconds(3), Duration.ofSeconds(10), "url-clf-v1", false
        );
        AiAnalysisProvider failingProvider = mock(AiAnalysisProvider.class);
        when(failingProvider.isEnabled()).thenReturn(true);
        when(failingProvider.analyze(any())).thenThrow(
                new AiIntegrationException(AiErrorCode.CONNECTION_TIMEOUT, "Timed out")
        );
        AiAnalysisService realFailingAiService = new AiAnalysisService(
                aiProps, failingProvider, new AiEvidenceMapper(aiProps)
        );
        when(aiAnalysisService.evaluateUrl(any(), any(), any()))
                .thenAnswer(inv -> realFailingAiService.evaluateUrl(inv.getArgument(0), inv.getArgument(1), inv.getArgument(2)));

        when(repository.findById(id)).thenReturn(Optional.of(pending));
        when(orchestrator.refreshAnalysisStatus(id)).thenReturn(completed);
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisResult failedAiResult = service.getAnalysisById(id);

        // AI failure must block SAFE (COULD_NOT_VERIFY) without creating false MALICIOUS/DANGEROUS
        assertThat(failedAiResult.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(failedAiResult.decisionStatus()).isNotEqualTo(DecisionStatus.SAFE);
        assertThat(failedAiResult.decisionStatus()).isNotEqualTo(DecisionStatus.DANGEROUS);
        assertThat(failedAiResult.evidence()).anyMatch(e -> e.source() == AnalysisSource.AI_MODEL);

        // Now test successful malicious AI evidence included in workflow
        AiAnalysisProvider maliciousProvider = mock(AiAnalysisProvider.class);
        when(maliciousProvider.isEnabled()).thenReturn(true);
        when(maliciousProvider.analyze(any())).thenReturn(new AiAnalysisResult(
                AiPredictionLabel.MALICIOUS, 0.94, false, "url-clf-v1", Instant.now(), null
        ));
        AiAnalysisService realMaliciousAiService = new AiAnalysisService(
                aiProps, maliciousProvider, new AiEvidenceMapper(aiProps)
        );
        when(aiAnalysisService.evaluateUrl(any(), any(), any()))
                .thenAnswer(inv -> realMaliciousAiService.evaluateUrl(inv.getArgument(0), inv.getArgument(1), inv.getArgument(2)));

        completed.setDecisionStatus(null);
        completed.setVerdictPolicyVersion(null);
        UrlAnalysisResult maliciousAiResult = service.getAnalysisById(id);
        assertThat(maliciousAiResult.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(maliciousAiResult.evidence()).anyMatch(e -> e.source() == AnalysisSource.AI_MODEL);
    }
}
