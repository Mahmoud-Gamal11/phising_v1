package com.phishbust.url.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.common.exception.ResourceNotFoundException;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.config.UrlAnalysisProperties;
import com.phishbust.config.VirusTotalProperties;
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
    private UrlAnalysisRecordRepository repository;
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
        orchestrator = mock(UrlThreatIntelligenceOrchestrator.class);
        repository = mock(UrlAnalysisRecordRepository.class);
        service = new UrlAnalysisServiceImpl(
                new UrlValidator(urlProps),
                new UrlNormalizer(),
                new UrlHasher(),
                orchestrator,
                repository,
                new UrlAnalysisMapper(),
                new DefaultVerdictPolicy(),
                vtProps,
                lexicalEngine
        );
    }

    @Test
    void returnsCompletedCacheHitWithoutSubmittingNewScan() {
        UrlAnalysisRecord cached = new UrlAnalysisRecord(
                "https://phish.test/login", "https://phish.test/login", "hash",
                AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(cached, "id", UUID.randomUUID());
        cached.applyDetectionStats(new DetectionStats(3, 0, 60, 5, 0, 68));
        cached.setCacheExpiresAt(Instant.now().plus(Duration.ofHours(12)));

        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.of(cached));
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisResult result = service.analyzeUrl("HTTPS://PHISH.TEST/login");

        assertThat(result.resolution()).isEqualTo(AnalysisResolution.CACHE_HIT);
        assertThat(result.analysisStatus()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(result.retryAfterSeconds()).isNull();
        assertThat(result.signals()).extracting(SecuritySignal::code)
                .contains(SuspiciousKeywordExtractor.SIGNAL_CODE);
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
        when(orchestrator.submitOrReuseAnalysis(any())).thenReturn(existing);

        UrlAnalysisResult result = service.analyzeUrl("https://pending.test");

        assertThat(result.resolution()).isEqualTo(AnalysisResolution.PENDING_REUSE);
        assertThat(result.analysisStatus()).isEqualTo(AnalysisStatus.ANALYZING);
        assertThat(result.retryAfterSeconds()).isEqualTo(5L);
    }

    @Test
    void returnsFailedCouldNotVerifyWhenProviderSubmissionIsRateLimited() {
        when(orchestrator.findActiveCompletedCache(any())).thenReturn(Optional.empty());
        when(orchestrator.findActiveFailedRecord(any())).thenReturn(Optional.empty());
        when(orchestrator.submitOrReuseAnalysis(any())).thenAnswer(inv -> {
            UrlAnalysisRecord rec = inv.getArgument(0);
            rec.setAnalysisStatus(AnalysisStatus.FAILED);
            rec.setDecisionStatus(DecisionStatus.COULD_NOT_VERIFY);
            rec.setRiskLevel(RiskLevel.UNKNOWN);
            rec.setCacheExpiresAt(Instant.now().plus(Duration.ofMinutes(15)));
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL, ThreatIntelligenceErrorCode.RATE_LIMITED, "Rate limited"
            );
        });

        UrlAnalysisResult result = service.analyzeUrl("https://ratelimit.test");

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
    void refreshesPendingRecordAndAppliesVerdictPolicyOnCompletion() {
        UUID id = UUID.randomUUID();
        UrlAnalysisRecord pending = new UrlAnalysisRecord(
                "https://example.test", "https://example.test", "hash",
                AnalysisStatus.PENDING, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(pending, "id", id);

        UrlAnalysisRecord completed = new UrlAnalysisRecord(
                "http://192.168.1.10/login", "http://192.168.1.10/login", "hash",
                AnalysisStatus.COMPLETED, AnalysisSource.VIRUSTOTAL
        );
        ReflectionTestUtils.setField(completed, "id", id);
        completed.applyDetectionStats(new DetectionStats(0, 0, 70, 5, 0, 75));

        when(repository.findById(id)).thenReturn(Optional.of(pending));
        when(orchestrator.refreshAnalysisStatus(id)).thenReturn(completed);
        when(repository.save(any(UrlAnalysisRecord.class))).thenAnswer(inv -> inv.getArgument(0));

        UrlAnalysisResult result = service.getAnalysisById(id);

        assertThat(result.analysisStatus()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(result.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(result.resolution()).isEqualTo(AnalysisResolution.RETRIEVED);
        assertThat(result.signals()).extracting(SecuritySignal::code)
                .containsExactly(IpAddressHostExtractor.SIGNAL_CODE, SuspiciousKeywordExtractor.SIGNAL_CODE);
        verify(orchestrator).refreshAnalysisStatus(id);
    }
}
