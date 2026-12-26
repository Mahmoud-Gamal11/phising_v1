package com.phishbust.integration.threatintel.virustotal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceResult;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalAnalysisResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlReportResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlSubmissionResponse;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class VirusTotalMapperTest {

    private final VirusTotalMapper mapper = new VirusTotalMapper();

    @Test
    void encodesUrlToBase64UrlWithoutPadding() {
        String encoded = mapper.encodeUrlId("https://example.com/login");
        assertThat(encoded).doesNotContain("=", "+", "/");
        assertThat(encoded).isEqualTo("aHR0cHM6Ly9leGFtcGxlLmNvbS9sb2dpbg");
    }

    @Test
    void mapsValidSubmissionResponse() {
        VirusTotalUrlSubmissionResponse dto = new VirusTotalUrlSubmissionResponse(
                new VirusTotalUrlSubmissionResponse.Data("analysis", "u-abc123-1700000000")
        );

        ThreatIntelligenceSubmission submission = mapper.toSubmission(dto);

        assertThat(submission.source()).isEqualTo(AnalysisSource.VIRUSTOTAL);
        assertThat(submission.providerAnalysisId()).isEqualTo("u-abc123-1700000000");
        assertThat(submission.status()).isEqualTo(AnalysisStatus.PENDING);
    }

    @Test
    void rejectsMalformedSubmissionWithoutId() {
        VirusTotalUrlSubmissionResponse dto = new VirusTotalUrlSubmissionResponse(
                new VirusTotalUrlSubmissionResponse.Data("analysis", "  ")
        );

        assertThatThrownBy(() -> mapper.toSubmission(dto))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.MALFORMED_RESPONSE);
    }

    @Test
    void mapsQueuedAndInProgressAnalysisStatuses() {
        VirusTotalAnalysisResponse queued = new VirusTotalAnalysisResponse(
                new VirusTotalAnalysisResponse.Data(
                        "u-123",
                        "analysis",
                        new VirusTotalAnalysisResponse.Attributes("queued", null, null)
                )
        );
        VirusTotalAnalysisResponse inProgress = new VirusTotalAnalysisResponse(
                new VirusTotalAnalysisResponse.Data(
                        "u-123",
                        "analysis",
                        new VirusTotalAnalysisResponse.Attributes("in-progress", null, null)
                )
        );

        assertThat(mapper.toAnalysisResult(queued).status()).isEqualTo(AnalysisStatus.PENDING);
        assertThat(mapper.toAnalysisResult(inProgress).status()).isEqualTo(AnalysisStatus.ANALYZING);
    }

    @Test
    void mapsCompletedAnalysisAndDetectionStats() {
        VirusTotalAnalysisResponse completed = new VirusTotalAnalysisResponse(
                new VirusTotalAnalysisResponse.Data(
                        "u-123",
                        "analysis",
                        new VirusTotalAnalysisResponse.Attributes(
                                "completed",
                                1735000000L,
                                new VirusTotalAnalysisResponse.Stats(4, 2, 65, 11, 1)
                        )
                )
        );

        ThreatIntelligenceResult result = mapper.toAnalysisResult(completed);

        assertThat(result.status()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(result.analyzedAt()).isEqualTo(Instant.ofEpochSecond(1735000000L));
        assertThat(result.detectionStats().maliciousCount()).isEqualTo(4);
        assertThat(result.detectionStats().suspiciousCount()).isEqualTo(2);
        assertThat(result.detectionStats().harmlessCount()).isEqualTo(65);
        assertThat(result.detectionStats().undetectedCount()).isEqualTo(11);
        assertThat(result.detectionStats().timeoutCount()).isEqualTo(1);
        assertThat(result.detectionStats().totalEngines()).isEqualTo(83);
    }

    @Test
    void rejectsCompletedAnalysisMissingStats() {
        VirusTotalAnalysisResponse malformed = new VirusTotalAnalysisResponse(
                new VirusTotalAnalysisResponse.Data(
                        "u-123",
                        "analysis",
                        new VirusTotalAnalysisResponse.Attributes("completed", 1735000000L, null)
                )
        );

        assertThatThrownBy(() -> mapper.toAnalysisResult(malformed))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.MALFORMED_RESPONSE);
    }

    @Test
    void mapsUrlReportResponse() {
        VirusTotalUrlReportResponse report = new VirusTotalUrlReportResponse(
                new VirusTotalUrlReportResponse.Data(
                        "url-hash-id",
                        "url",
                        new VirusTotalUrlReportResponse.Attributes(
                                1735000100L,
                                new VirusTotalAnalysisResponse.Stats(1, 0, 70, 5, 0)
                        )
                )
        );

        ThreatIntelligenceResult result = mapper.toUrlReportResult(report);

        assertThat(result.status()).isEqualTo(AnalysisStatus.COMPLETED);
        assertThat(result.detectionStats().maliciousCount()).isEqualTo(1);
        assertThat(result.detectionStats().totalEngines()).isEqualTo(76);
    }
}
