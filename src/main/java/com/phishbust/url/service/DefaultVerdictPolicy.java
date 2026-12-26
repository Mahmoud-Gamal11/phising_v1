package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.VerdictEvaluation;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Conservative default {@link VerdictPolicy} ({@value #POLICY_VERSION}).
 *
 * <p>Policy rules:
 * <ul>
 *   <li>{@code PENDING} / {@code ANALYZING}: decision and risk level remain {@code null}.</li>
 *   <li>{@code FAILED}: returns {@link DecisionStatus#COULD_NOT_VERIFY} and {@link RiskLevel#UNKNOWN}
 *       (never {@link DecisionStatus#SAFE}).</li>
 *   <li>{@code COMPLETED} with missing/zero engine stats: returns {@link DecisionStatus#COULD_NOT_VERIFY}
 *       and {@link RiskLevel#UNKNOWN}.</li>
 *   <li>{@code COMPLETED} with {@code maliciousCount > 0}: returns {@link DecisionStatus#DANGEROUS}
 *       with {@code riskLevel = null} (no arbitrary risk-tier thresholds invented).</li>
 *   <li>{@code COMPLETED} with {@code maliciousCount == 0}: returns {@link DecisionStatus#COULD_NOT_VERIFY}
 *       and {@link RiskLevel#UNKNOWN} because zero malicious detections from a single threat
 *       intelligence provider do not establish absolute safety.</li>
 * </ul>
 */
@Component
public class DefaultVerdictPolicy implements VerdictPolicy {

    public static final String POLICY_VERSION = "v1-conservative";

    @Override
    public String policyVersion() {
        return POLICY_VERSION;
    }

    @Override
    public VerdictEvaluation evaluate(
            AnalysisStatus status,
            DetectionStats detectionStats,
            List<SecuritySignal> signals
    ) {
        if (status == null || status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING) {
            return new VerdictEvaluation(null, null, "Analysis is in progress.", POLICY_VERSION);
        }

        if (status == AnalysisStatus.FAILED) {
            return new VerdictEvaluation(
                    DecisionStatus.COULD_NOT_VERIFY,
                    RiskLevel.UNKNOWN,
                    "Threat intelligence analysis failed or was unavailable.",
                    POLICY_VERSION
            );
        }

        if (detectionStats == null || detectionStats.totalEngines() <= 0) {
            return new VerdictEvaluation(
                    DecisionStatus.COULD_NOT_VERIFY,
                    RiskLevel.UNKNOWN,
                    "No security engine statistics were available to evaluate.",
                    POLICY_VERSION
            );
        }

        if (detectionStats.maliciousCount() > 0) {
            return new VerdictEvaluation(
                    DecisionStatus.DANGEROUS,
                    null,
                    "One or more threat intelligence engines flagged this URL as malicious.",
                    POLICY_VERSION
            );
        }

        return new VerdictEvaluation(
                DecisionStatus.COULD_NOT_VERIFY,
                RiskLevel.UNKNOWN,
                "Zero malicious detections alone do not guarantee safety; additional signals or a confirmed safety policy are required.",
                POLICY_VERSION
        );
    }
}
