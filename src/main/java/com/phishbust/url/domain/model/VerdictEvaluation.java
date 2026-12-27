package com.phishbust.url.domain.model;

import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.url.verdict.EvidenceItem;
import java.time.Instant;
import java.util.List;

/**
 * Explainable outcome of evaluating multi-source security evidence through a
 * {@link com.phishbust.url.service.VerdictPolicy}.
 */
public record VerdictEvaluation(
        DecisionStatus decisionStatus,
        RiskLevel riskLevel,
        String summary,
        List<String> reasons,
        List<EvidenceItem> evidence,
        String policyVersion,
        Instant evaluatedAt
) {

    public VerdictEvaluation {
        reasons = reasons == null ? List.of() : List.copyOf(reasons);
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
        evaluatedAt = evaluatedAt == null ? Instant.now() : evaluatedAt;
    }

    public String reason() {
        return summary;
    }
}
