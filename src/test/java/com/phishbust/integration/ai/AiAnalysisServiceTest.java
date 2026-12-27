package com.phishbust.integration.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.phishbust.config.AiIntegrationProperties;
import com.phishbust.url.verdict.EvidenceAssessment;
import com.phishbust.url.verdict.EvidenceAvailability;
import com.phishbust.url.verdict.EvidenceItem;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class AiAnalysisServiceTest {

    @Test
    void returnsEmptyWithoutCallingProviderWhenDisabled() {
        AiAnalysisProvider provider = mock(AiAnalysisProvider.class);
        AiIntegrationProperties disabled = AiIntegrationProperties.disabledDefaults();
        AiAnalysisService service = new AiAnalysisService(disabled, provider, new AiEvidenceMapper(disabled));

        Optional<EvidenceItem> result = service.evaluateUrl("https://example.test", "hash", List.of());

        assertThat(result).isEmpty();
        verifyNoInteractions(provider);
    }

    @Test
    void returnsUnavailableIndeterminateWhenEnabledWithNoOpProvider() {
        AiIntegrationProperties enabled = new AiIntegrationProperties(
                true, "https://ai.internal.test", Duration.ofSeconds(3), Duration.ofSeconds(10), "", false
        );
        AiAnalysisService service = new AiAnalysisService(
                enabled, new NoOpAiAnalysisProvider(), new AiEvidenceMapper(enabled)
        );

        Optional<EvidenceItem> result = service.evaluateUrl("https://example.test", "hash", List.of());

        assertThat(result).isPresent();
        assertThat(result.get().availability()).isEqualTo(EvidenceAvailability.UNAVAILABLE);
        assertThat(result.get().assessment()).isEqualTo(EvidenceAssessment.INDETERMINATE);
    }

    @Test
    void handlesTimeoutsAndConnectionFailuresSafelyWithoutBreakingWorkflow() {
        AiAnalysisProvider provider = mock(AiAnalysisProvider.class);
        when(provider.isEnabled()).thenReturn(true);
        when(provider.analyze(any())).thenThrow(
                new AiIntegrationException(AiErrorCode.RESPONSE_TIMEOUT, "AI service timed out")
        );

        AiIntegrationProperties enabled = new AiIntegrationProperties(
                true, "https://ai.internal.test", Duration.ofSeconds(3), Duration.ofSeconds(10), "", false
        );
        AiAnalysisService service = new AiAnalysisService(enabled, provider, new AiEvidenceMapper(enabled));

        Optional<EvidenceItem> result = service.evaluateUrl("https://example.test", "hash", List.of());

        assertThat(result).isPresent();
        assertThat(result.get().availability()).isEqualTo(EvidenceAvailability.FAILED);
        assertThat(result.get().assessment()).isEqualTo(EvidenceAssessment.INDETERMINATE);
    }

    @Test
    void returnsMappedAvailableEvidenceWhenProviderSucceeds() {
        AiAnalysisProvider provider = mock(AiAnalysisProvider.class);
        when(provider.isEnabled()).thenReturn(true);
        when(provider.analyze(any())).thenReturn(new AiAnalysisResult(
                AiPredictionLabel.SUSPICIOUS, 0.72, false, "url-clf-v1", Instant.now(), null
        ));

        AiIntegrationProperties enabled = new AiIntegrationProperties(
                true, "https://ai.internal.test", Duration.ofSeconds(3), Duration.ofSeconds(10), "url-clf-v1", false
        );
        AiAnalysisService service = new AiAnalysisService(enabled, provider, new AiEvidenceMapper(enabled));

        Optional<EvidenceItem> result = service.evaluateUrl("https://example.test", "hash", List.of());

        assertThat(result).isPresent();
        assertThat(result.get().availability()).isEqualTo(EvidenceAvailability.AVAILABLE);
        assertThat(result.get().assessment()).isEqualTo(EvidenceAssessment.SUSPICIOUS);
    }
}
