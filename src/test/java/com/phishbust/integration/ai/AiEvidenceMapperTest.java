package com.phishbust.integration.ai;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.config.AiIntegrationProperties;
import com.phishbust.config.VerdictPolicyProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.verdict.EvidenceAssessment;
import com.phishbust.url.verdict.EvidenceAvailability;
import com.phishbust.url.verdict.EvidenceItem;
import com.phishbust.url.verdict.LexicalEvidenceEvaluator;
import com.phishbust.url.verdict.MultiSignalVerdictPolicy;
import com.phishbust.url.verdict.VerdictEvidenceContext;
import com.phishbust.url.verdict.VirusTotalEvidenceEvaluator;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class AiEvidenceMapperTest {

    private static final Instant NOW = Instant.parse("2026-12-26T20:00:00Z");

    @Test
    void mapsValidMaliciousSuspiciousAndBenignPredictionsSafely() {
        AiIntegrationProperties props = new AiIntegrationProperties(
                true, "https://ai.internal.test", Duration.ofSeconds(3), Duration.ofSeconds(10), "url-clf-v1", false
        );
        AiEvidenceMapper mapper = new AiEvidenceMapper(props);

        EvidenceItem malicious = mapper.mapResult(
                new AiAnalysisResult(AiPredictionLabel.MALICIOUS, 0.92, false, "url-clf-v1", NOW, null), NOW);
        assertThat(malicious.source()).isEqualTo(AnalysisSource.AI_MODEL);
        assertThat(malicious.availability()).isEqualTo(EvidenceAvailability.AVAILABLE);
        assertThat(malicious.assessment()).isEqualTo(EvidenceAssessment.MALICIOUS);
        assertThat(malicious.severity()).isEqualTo(SignalSeverity.HIGH);

        EvidenceItem suspicious = mapper.mapResult(
                new AiAnalysisResult(AiPredictionLabel.SUSPICIOUS, 0.65, false, "url-clf-v1", NOW, null), NOW);
        assertThat(suspicious.assessment()).isEqualTo(EvidenceAssessment.SUSPICIOUS);
        assertThat(suspicious.severity()).isEqualTo(SignalSeverity.MEDIUM);

        // Uncalibrated BENIGN is treated neutrally by default (not CLEAN proof)
        EvidenceItem uncalibratedBenign = mapper.mapResult(
                new AiAnalysisResult(AiPredictionLabel.BENIGN, 0.95, false, "url-clf-v1", NOW, null), NOW);
        assertThat(uncalibratedBenign.assessment()).isEqualTo(EvidenceAssessment.NEUTRAL);

        // Calibrated BENIGN maps to CLEAN
        EvidenceItem calibratedBenign = mapper.mapResult(
                new AiAnalysisResult(AiPredictionLabel.BENIGN, 0.95, true, "url-clf-v1", NOW, null), NOW);
        assertThat(calibratedBenign.assessment()).isEqualTo(EvidenceAssessment.CLEAN);
    }

    @Test
    void mapsMissingPredictionInvalidConfidenceUnsupportedVersionAndMissingTimestampAsIncompleteIndeterminate() {
        AiIntegrationProperties props = new AiIntegrationProperties(
                true, "https://ai.internal.test", Duration.ofSeconds(3), Duration.ofSeconds(10), "url-clf-v1", false
        );
        AiEvidenceMapper mapper = new AiEvidenceMapper(props);

        for (AiAnalysisResult invalid : List.of(
                new AiAnalysisResult(null, 0.5, true, "url-clf-v1", NOW, null),
                new AiAnalysisResult(AiPredictionLabel.UNKNOWN, 0.5, true, "url-clf-v1", NOW, null),
                new AiAnalysisResult(AiPredictionLabel.BENIGN, -0.1, true, "url-clf-v1", NOW, null),
                new AiAnalysisResult(AiPredictionLabel.BENIGN, 1.5, true, "url-clf-v1", NOW, null),
                new AiAnalysisResult(AiPredictionLabel.BENIGN, Double.NaN, true, "url-clf-v1", NOW, null),
                new AiAnalysisResult(AiPredictionLabel.BENIGN, 0.9, true, "wrong-v2", NOW, null),
                new AiAnalysisResult(AiPredictionLabel.BENIGN, 0.9, true, "", NOW, null),
                new AiAnalysisResult(AiPredictionLabel.BENIGN, 0.9, true, "url-clf-v1", null, null)
        )) {
            EvidenceItem mapped = mapper.mapResult(invalid, NOW);
            assertThat(mapped.availability()).isEqualTo(EvidenceAvailability.INCOMPLETE);
            assertThat(mapped.assessment()).isEqualTo(EvidenceAssessment.INDETERMINATE);
        }
    }

    @Test
    void calibratedBenignAiEvidenceCannotBypassSafeEligibilityOrOverrideMaliciousVirusTotal() {
        AiEvidenceMapper mapper = new AiEvidenceMapper(AiIntegrationProperties.disabledDefaults());
        VerdictPolicyProperties verdictProps = VerdictPolicyProperties.defaults();
        MultiSignalVerdictPolicy policy = new MultiSignalVerdictPolicy(
                new VirusTotalEvidenceEvaluator(verdictProps),
                new LexicalEvidenceEvaluator(),
                verdictProps
        );

        EvidenceItem benignAi = mapper.mapResult(
                new AiAnalysisResult(AiPredictionLabel.BENIGN, 0.99, true, "url-clf-v1", NOW, null), NOW);

        // AI benign + VT FAILED -> COULD_NOT_VERIFY (cannot bypass SAFE)
        VerdictEvaluation vtFailed = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.FAILED, DetectionStats.empty(), null, List.of(), true, List.of(benignAi), NOW
        ));
        assertThat(vtFailed.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);

        // AI benign + VT MALICIOUS -> DANGEROUS (cannot override VT malicious)
        VerdictEvaluation vtMalicious = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, new DetectionStats(2, 0, 68, 5, 0, 75), NOW.minusSeconds(30),
                List.of(), true, List.of(benignAi), NOW
        ));
        assertThat(vtMalicious.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
    }
}
