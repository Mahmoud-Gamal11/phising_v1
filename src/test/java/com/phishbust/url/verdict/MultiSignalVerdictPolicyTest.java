package com.phishbust.url.verdict;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.config.VerdictPolicyProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.lexical.extractor.HostnameCharacteristicsExtractor;
import com.phishbust.url.lexical.extractor.IpAddressHostExtractor;
import com.phishbust.url.lexical.extractor.SuspiciousKeywordExtractor;
import com.phishbust.url.lexical.extractor.UrlAuthorityStructureExtractor;
import com.phishbust.url.lexical.extractor.UrlLengthExtractor;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class MultiSignalVerdictPolicyTest {

    private static final Instant NOW = Instant.parse("2026-12-26T12:00:00Z");

    private MultiSignalVerdictPolicy policy;

    @BeforeEach
    void setUp() {
        VerdictPolicyProperties props = VerdictPolicyProperties.defaults();
        policy = new MultiSignalVerdictPolicy(
                new VirusTotalEvidenceEvaluator(props),
                new LexicalEvidenceEvaluator(),
                props
        );
    }

    @Test
    void maliciousVirusTotalWithNoLexicalSignalsProducesDangerousHighAndCriticalAtConsensus() {
        VerdictEvaluation high = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED,
                new DetectionStats(2, 0, 68, 5, 0, 75),
                NOW.minusSeconds(60),
                List.of(),
                true,
                List.of(),
                NOW
        ));
        assertThat(high.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(high.riskLevel()).isEqualTo(RiskLevel.HIGH);
        assertThat(high.policyVersion()).isEqualTo(MultiSignalVerdictPolicy.POLICY_VERSION);
        assertThat(high.reasons()).isNotEmpty();

        VerdictEvaluation critical = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED,
                new DetectionStats(6, 1, 60, 8, 0, 75),
                NOW.minusSeconds(60),
                List.of(),
                true,
                List.of(),
                NOW
        ));
        assertThat(critical.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(critical.riskLevel()).isEqualTo(RiskLevel.CRITICAL);
    }

    @Test
    void maliciousVirusTotalCombinedWithHighLexicalEscalatesToCritical() {
        SecuritySignal userInfo = signal(UrlAuthorityStructureExtractor.URL_CONTAINS_USERINFO, SignalSeverity.HIGH);

        VerdictEvaluation eval = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED,
                new DetectionStats(1, 0, 70, 4, 0, 75),
                NOW.minusSeconds(60),
                List.of(userInfo),
                true,
                List.of(),
                NOW
        ));

        assertThat(eval.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(eval.riskLevel()).isEqualTo(RiskLevel.CRITICAL);
    }

    @Test
    void freshCompleteCleanVirusTotalWithNoOrInfoOnlyLexicalSignalsProducesSafeLow() {
        DetectionStats clean = new DetectionStats(0, 0, 70, 5, 0, 75);

        VerdictEvaluation cleanEval = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(120), List.of(), true, List.of(), NOW
        ));
        assertThat(cleanEval.decisionStatus()).isEqualTo(DecisionStatus.SAFE);
        assertThat(cleanEval.riskLevel()).isEqualTo(RiskLevel.LOW);

        // Punycode INFO alone must not prevent SAFE or trigger DANGEROUS
        SecuritySignal punycode = signal(HostnameCharacteristicsExtractor.PUNYCODE_HOSTNAME, SignalSeverity.INFO);
        VerdictEvaluation punycodeEval = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(120), List.of(punycode), true, List.of(), NOW
        ));
        assertThat(punycodeEval.decisionStatus()).isEqualTo(DecisionStatus.SAFE);
        assertThat(punycodeEval.riskLevel()).isEqualTo(RiskLevel.LOW);
    }

    @Test
    void cleanVirusTotalWithSingleLowLexicalSignalProducesCouldNotVerifyNeverSafeOrDangerous() {
        DetectionStats clean = new DetectionStats(0, 0, 70, 5, 0, 75);
        SecuritySignal singleLogin = signal(SuspiciousKeywordExtractor.SIGNAL_CODE, SignalSeverity.LOW);

        VerdictEvaluation eval = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(60), List.of(singleLogin), true, List.of(), NOW
        ));

        assertThat(eval.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(eval.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);
    }

    @Test
    void correlatedLowLengthSignalsAreNotDoubleCountedAsIndependentSuspiciousCategories() {
        DetectionStats clean = new DetectionStats(0, 0, 70, 5, 0, 75);
        List<SecuritySignal> correlated = List.of(
                signal(UrlLengthExtractor.SIGNAL_CODE, SignalSeverity.LOW),
                signal(HostnameCharacteristicsExtractor.UNUSUAL_HOSTNAME_LENGTH, SignalSeverity.LOW)
        );

        VerdictEvaluation eval = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(60), correlated, true, List.of(), NOW
        ));

        assertThat(eval.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(eval.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);

        // Two independent LOW categories (LENGTH + KEYWORDS) do elevate to SUSPICIOUS / MEDIUM
        List<SecuritySignal> independent = List.of(
                signal(UrlLengthExtractor.SIGNAL_CODE, SignalSeverity.LOW),
                signal(SuspiciousKeywordExtractor.SIGNAL_CODE, SignalSeverity.LOW)
        );
        VerdictEvaluation independentEval = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(60), independent, true, List.of(), NOW
        ));
        assertThat(independentEval.decisionStatus()).isEqualTo(DecisionStatus.SUSPICIOUS);
        assertThat(independentEval.riskLevel()).isEqualTo(RiskLevel.MEDIUM);
    }

    @Test
    void conflictingCleanVirusTotalAndSuspiciousLexicalProducesSuspiciousAndExplainsConflict() {
        DetectionStats clean = new DetectionStats(0, 0, 70, 5, 0, 75);
        SecuritySignal ipHost = signal(IpAddressHostExtractor.SIGNAL_CODE, SignalSeverity.MEDIUM);

        VerdictEvaluation mediumConflict = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(60), List.of(ipHost), true, List.of(), NOW
        ));
        assertThat(mediumConflict.decisionStatus()).isEqualTo(DecisionStatus.SUSPICIOUS);
        assertThat(mediumConflict.riskLevel()).isEqualTo(RiskLevel.MEDIUM);
        assertThat(mediumConflict.reasons()).anyMatch(r -> r.contains("Conflicting evidence"));

        SecuritySignal userInfo = signal(UrlAuthorityStructureExtractor.URL_CONTAINS_USERINFO, SignalSeverity.HIGH);
        VerdictEvaluation highConflict = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(60), List.of(userInfo), true, List.of(), NOW
        ));
        assertThat(highConflict.decisionStatus()).isEqualTo(DecisionStatus.SUSPICIOUS);
        assertThat(highConflict.riskLevel()).isEqualTo(RiskLevel.HIGH);
    }

    @Test
    void staleOrIncompleteCleanVirusTotalNeverProducesSafe() {
        DetectionStats clean = new DetectionStats(0, 0, 70, 5, 0, 75);
        VerdictEvaluation stale = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minus(Duration.ofHours(30)), List.of(), true, List.of(), NOW
        ));
        assertThat(stale.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(stale.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);
        assertThat(stale.evidence().getFirst().availability()).isEqualTo(EvidenceAvailability.STALE);

        DetectionStats incomplete = new DetectionStats(0, 0, 5, 2, 0, 7);
        VerdictEvaluation lowEngines = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, incomplete, NOW.minusSeconds(60), List.of(), true, List.of(), NOW
        ));
        assertThat(lowEngines.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(lowEngines.evidence().getFirst().availability()).isEqualTo(EvidenceAvailability.INCOMPLETE);
    }

    @Test
    void missingAnalyzedAtTimestampCannotProduceSafeAndDoesNotCreateFalseMaliciousEvidence() {
        DetectionStats clean = new DetectionStats(0, 0, 70, 5, 0, 75);

        VerdictEvaluation missingTimestampClean = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, null, List.of(), true, List.of(), NOW
        ));
        assertThat(missingTimestampClean.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(missingTimestampClean.decisionStatus()).isNotEqualTo(DecisionStatus.SAFE);
        assertThat(missingTimestampClean.decisionStatus()).isNotEqualTo(DecisionStatus.DANGEROUS);
        assertThat(missingTimestampClean.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);
        assertThat(missingTimestampClean.evidence().getFirst().availability()).isEqualTo(EvidenceAvailability.INCOMPLETE);
        assertThat(missingTimestampClean.evidence().getFirst().assessment()).isEqualTo(EvidenceAssessment.INDETERMINATE);

        // Positive malicious detections with a missing timestamp remain MALICIOUS / DANGEROUS
        DetectionStats malicious = new DetectionStats(2, 0, 68, 5, 0, 75);
        VerdictEvaluation missingTimestampMalicious = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, malicious, null, List.of(), true, List.of(), NOW
        ));
        assertThat(missingTimestampMalicious.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(missingTimestampMalicious.evidence().getFirst().availability()).isEqualTo(EvidenceAvailability.INCOMPLETE);
        assertThat(missingTimestampMalicious.evidence().getFirst().assessment()).isEqualTo(EvidenceAssessment.MALICIOUS);
    }

    @Test
    void failedOrUnavailableVirusTotalReturnsCouldNotVerifyWhenCleanOrSuspiciousWhenLexicalFlags() {
        VerdictEvaluation failedClean = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.FAILED, DetectionStats.empty(), null, List.of(), true, List.of(), NOW
        ));
        assertThat(failedClean.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(failedClean.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);

        SecuritySignal ipHost = signal(IpAddressHostExtractor.SIGNAL_CODE, SignalSeverity.MEDIUM);
        VerdictEvaluation failedWithLexical = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.FAILED, DetectionStats.empty(), null, List.of(ipHost), true, List.of(), NOW
        ));
        assertThat(failedWithLexical.decisionStatus()).isEqualTo(DecisionStatus.SUSPICIOUS);
        assertThat(failedWithLexical.riskLevel()).isEqualTo(RiskLevel.MEDIUM);
    }

    @Test
    void pendingVirusTotalStaysInProgressUnlessHighSeverityLexicalIndicatorExists() {
        VerdictEvaluation pendingClean = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.PENDING, DetectionStats.empty(), null, List.of(), true, List.of(), NOW
        ));
        assertThat(pendingClean.decisionStatus()).isNull();
        assertThat(pendingClean.riskLevel()).isNull();

        SecuritySignal userInfo = signal(UrlAuthorityStructureExtractor.URL_CONTAINS_USERINFO, SignalSeverity.HIGH);
        VerdictEvaluation pendingHigh = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.PENDING, DetectionStats.empty(), null, List.of(userInfo), true, List.of(), NOW
        ));
        assertThat(pendingHigh.decisionStatus()).isEqualTo(DecisionStatus.SUSPICIOUS);
        assertThat(pendingHigh.riskLevel()).isEqualTo(RiskLevel.HIGH);
    }

    @Test
    void supportsAdditionalFutureAiEvidenceAndRespectsAllowSafeFlag() {
        DetectionStats clean = new DetectionStats(0, 0, 70, 5, 0, 75);
        EvidenceItem futureAiMalicious = new EvidenceItem(
                AnalysisSource.INTERNAL,
                "AI_CLASSIFIER",
                EvidenceAvailability.AVAILABLE,
                EvidenceAssessment.MALICIOUS,
                SignalSeverity.HIGH,
                NOW,
                "Simulated future AI classifier flagged phishing structure.",
                null
        );

        VerdictEvaluation aiEval = policy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(30), List.of(), true, List.of(futureAiMalicious), NOW
        ));
        assertThat(aiEval.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(aiEval.riskLevel()).isEqualTo(RiskLevel.HIGH);

        // When allowSafeClassification is disabled, even clean VT + clean lexical yields COULD_NOT_VERIFY
        VerdictPolicyProperties strictProps = new VerdictPolicyProperties(false, Duration.ofHours(24), 20, 5);
        MultiSignalVerdictPolicy strictPolicy = new MultiSignalVerdictPolicy(
                new VirusTotalEvidenceEvaluator(strictProps),
                new LexicalEvidenceEvaluator(),
                strictProps
        );
        VerdictEvaluation strictEval = strictPolicy.evaluate(new VerdictEvidenceContext(
                AnalysisStatus.COMPLETED, clean, NOW.minusSeconds(30), List.of(), true, List.of(), NOW
        ));
        assertThat(strictEval.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(strictEval.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);
    }

    private static SecuritySignal signal(String code, SignalSeverity severity) {
        return new SecuritySignal(code, AnalysisSource.LEXICAL_ANALYSIS, severity, "Test signal " + code, NOW);
    }
}
