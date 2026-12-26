package com.phishbust.url.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.VerdictEvaluation;
import java.util.List;
import org.junit.jupiter.api.Test;

class DefaultVerdictPolicyTest {

    private final DefaultVerdictPolicy policy = new DefaultVerdictPolicy();

    @Test
    void returnsNullDecisionWhileInProgress() {
        assertThat(policy.policyVersion()).isEqualTo(DefaultVerdictPolicy.POLICY_VERSION);
        VerdictEvaluation pending = policy.evaluate(AnalysisStatus.PENDING, DetectionStats.empty(), List.of());
        assertThat(pending.decisionStatus()).isNull();
        assertThat(pending.riskLevel()).isNull();
        assertThat(pending.policyVersion()).isEqualTo(DefaultVerdictPolicy.POLICY_VERSION);
    }

    @Test
    void returnsCouldNotVerifyOnFailureNeverSafe() {
        VerdictEvaluation failed = policy.evaluate(AnalysisStatus.FAILED, DetectionStats.empty(), List.of());
        assertThat(failed.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(failed.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);
    }

    @Test
    void returnsDangerousWhenAnyMaliciousDetectionExistsWithoutArbitraryRiskTier() {
        DetectionStats stats = new DetectionStats(1, 0, 65, 10, 0, 76);
        VerdictEvaluation eval = policy.evaluate(AnalysisStatus.COMPLETED, stats, List.of());
        assertThat(eval.decisionStatus()).isEqualTo(DecisionStatus.DANGEROUS);
        assertThat(eval.riskLevel()).isNull();
    }

    @Test
    void doesNotMarkZeroMaliciousDetectionsAsSafe() {
        DetectionStats zeroMalicious = new DetectionStats(0, 0, 70, 5, 0, 75);
        VerdictEvaluation eval = policy.evaluate(AnalysisStatus.COMPLETED, zeroMalicious, List.of());
        assertThat(eval.decisionStatus()).isEqualTo(DecisionStatus.COULD_NOT_VERIFY);
        assertThat(eval.decisionStatus()).isNotEqualTo(DecisionStatus.SAFE);
        assertThat(eval.riskLevel()).isEqualTo(RiskLevel.UNKNOWN);
    }
}
