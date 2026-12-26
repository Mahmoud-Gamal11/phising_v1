package com.phishbust.integration.threatintel.virustotal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.config.VirusTotalProperties;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlSubmissionResponse;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class VirusTotalAdapterTest {

    @Test
    void rejectsCallsWhenProviderIsDisabled() {
        VirusTotalClient client = mock(VirusTotalClient.class);
        VirusTotalProperties disabledProps = new VirusTotalProperties(
                false,
                "https://www.virustotal.com/api/v3",
                "",
                Duration.ofSeconds(5),
                Duration.ofSeconds(15),
                Duration.ofSeconds(5),
                6,
                1,
                Duration.ofMillis(500)
        );

        ThreatIntelligenceProvider provider = new VirusTotalAdapter(client, new VirusTotalMapper(), disabledProps);

        assertThat(provider.isEnabled()).isFalse();
        assertThat(provider.getSource()).isEqualTo(AnalysisSource.VIRUSTOTAL);
        assertThatThrownBy(() -> provider.submitUrl("https://example.test"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.PROVIDER_DISABLED);
        verifyNoInteractions(client);
    }

    @Test
    void delegatesSubmitUrlThroughThreatIntelligenceProviderContract() {
        VirusTotalClient client = mock(VirusTotalClient.class);
        VirusTotalProperties enabledProps = new VirusTotalProperties(
                true,
                "https://www.virustotal.com/api/v3",
                "mock-key",
                Duration.ofSeconds(5),
                Duration.ofSeconds(15),
                Duration.ofSeconds(5),
                6,
                1,
                Duration.ofMillis(500)
        );
        when(client.submitUrl("https://example.test")).thenReturn(
                new VirusTotalUrlSubmissionResponse(new VirusTotalUrlSubmissionResponse.Data("analysis", "vt-id-99"))
        );

        ThreatIntelligenceProvider provider = new VirusTotalAdapter(client, new VirusTotalMapper(), enabledProps);
        ThreatIntelligenceSubmission submission = provider.submitUrl("https://example.test");

        assertThat(submission.providerAnalysisId()).isEqualTo("vt-id-99");
        assertThat(submission.status()).isEqualTo(AnalysisStatus.PENDING);
        assertThat(submission.source()).isEqualTo(AnalysisSource.VIRUSTOTAL);
    }
}
