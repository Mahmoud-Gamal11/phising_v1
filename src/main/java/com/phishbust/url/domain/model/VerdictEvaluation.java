package com.phishbust.url.domain.model;

import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;

/**
 * Outcome of evaluating threat intelligence and future security signals through a
 * {@link com.phishbust.url.service.VerdictPolicy}, including the policy version identifier
 * for auditability and future Phase 5 cache re-evaluation readiness.
 */
public record VerdictEvaluation(
        DecisionStatus decisionStatus,
        RiskLevel riskLevel,
        String reason,
        String policyVersion
) {
}
