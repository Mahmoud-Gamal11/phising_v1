package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.verdict.VerdictEvidenceContext;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Legacy Phase 3 conservative {@link VerdictPolicy} ({@value #POLICY_VERSION}).
 * Retained as a reference policy; superseded as primary bean by
 * {@link com.phishbust.url.verdict.MultiSignalVerdictPolicy}.
 */
@Component
public class DefaultVerdictPolicy implements VerdictPolicy {

    public static final String POLICY_VERSION = "v1-conservative";

    @Override
    public String policyVersion() {
        return POLICY_VERSION;
    }

    @Override
    public VerdictEvaluation evaluate(VerdictEvidenceContext context) {
        AnalysisStatus status = context.analysisStatus();
        DetectionStats detectionStats = context.detectionStats();

        if (status == null || status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING) {
            return new VerdictEvaluation(
                    null, null,
                    "Analysis is in progress.",
                    List.of("Threat intelligence analysis is still in progress."),
                    List.of(),
                    POLICY_VERSION,
                    context.evaluatedAt()
            );
        }

        if (status == AnalysisStatus.FAILED) {
            return new VerdictEvaluation(
                    DecisionStatus.COULD_NOT_VERIFY,
                    RiskLevel.UNKNOWN,
                    "Threat intelligence analysis failed or was unavailable.",
                    List.of("Threat intelligence provider failed; never classified as SAFE."),
                    List.of(),
                    POLICY_VERSION,
                    context.evaluatedAt()
            );
        }

        if (detectionStats == null || detectionStats.totalEngines() <= 0) {
            return new VerdictEvaluation(
                    DecisionStatus.COULD_NOT_VERIFY,
                    RiskLevel.UNKNOWN,
                    "No security engine statistics were available to evaluate.",
                    List.of("Completed record lacked valid engine statistics."),
                    List.of(),
                    POLICY_VERSION,
                    context.evaluatedAt()
            );
        }

        if (detectionStats.maliciousCount() > 0) {
            return new VerdictEvaluation(
                    DecisionStatus.DANGEROUS,
                    null,
                    "One or more threat intelligence engines flagged this URL as malicious.",
                    List.of("Threat intelligence reported positive malicious detections."),
                    List.of(),
                    POLICY_VERSION,
                    context.evaluatedAt()
            );
        }

        return new VerdictEvaluation(
                DecisionStatus.COULD_NOT_VERIFY,
                RiskLevel.UNKNOWN,
                "Zero malicious detections alone do not guarantee safety; additional signals or a confirmed safety policy are required.",
                List.of("Conservative v1 policy does not classify zero detections as SAFE."),
                List.of(),
                POLICY_VERSION,
                context.evaluatedAt()
        );
    }
}
