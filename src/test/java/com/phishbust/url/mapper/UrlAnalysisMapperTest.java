package com.phishbust.url.mapper;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.entity.UrlAnalysisRecord;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.UrlAnalysisResult;
import com.phishbust.url.dto.response.UrlAnalysisResponse;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class UrlAnalysisMapperTest {

    private final UrlAnalysisMapper mapper = new UrlAnalysisMapper();

    @Test
    void mapsRecordToDomainAndResponse() {
        Instant now = Instant.now();
        UrlAnalysisRecord record = new UrlAnalysisRecord(
                "https://phish.example.test",
                "https://phish.example.test",
                "abc123",
                AnalysisStatus.COMPLETED,
                AnalysisSource.VIRUSTOTAL
        );
        record.setDecisionStatus(DecisionStatus.DANGEROUS);
        record.setRiskLevel(RiskLevel.HIGH);
        record.applyDetectionStats(new DetectionStats(5, 2, 60, 10, 0, 77));
        record.setAnalyzedAt(now);

        SecuritySignal signal = new SecuritySignal(
                "VT_MALICIOUS_DETECTION",
                AnalysisSource.VIRUSTOTAL,
                SignalSeverity.HIGH,
                "Multiple engines flagged this URL as malicious.",
                now
        );

        UrlAnalysisResult domain = mapper.toDomain(record, List.of(signal));
        UrlAnalysisResponse response = mapper.toResponse(domain);

        assertThat(response.originalUrl()).isEqualTo("https://phish.example.test");
        assertThat(response.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(response.riskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(response.detectionStats().maliciousCount()).isEqualTo(5);
        assertThat(response.signals()).hasSize(1);
        assertThat(response.signals().getFirst().code()).isEqualTo("VT_MALICIOUS_DETECTION");
    }
}
