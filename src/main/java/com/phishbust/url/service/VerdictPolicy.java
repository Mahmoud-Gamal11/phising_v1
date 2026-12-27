package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.verdict.VerdictEvidenceContext;
import java.time.Instant;
import java.util.List;

/**
 * Extension point for evaluating final user-facing decisions and risk levels from threat
 * intelligence statistics, lexical signals, and future security evidence (AI/ML, additional
 * threat intelligence providers).
 */
public interface VerdictPolicy {

    /**
     * Stable version identifier for this policy implementation (e.g., {@code v2-multi-signal}).
     * Enables detection and automatic reevaluation of stored records evaluated under older policies.
     */
    String policyVersion();

    /**
     * Evaluates multi-source security evidence into an explainable verdict and risk classification.
     *
     * @param context aggregated threat intelligence, lexical, freshness, and extensible evidence context
     * @return explainable verdict evaluation with policy version and timestamp
     */
    VerdictEvaluation evaluate(VerdictEvidenceContext context);

    /**
     * Convenience overload preserving backward compatibility for simple evaluation callers.
     */
    default VerdictEvaluation evaluate(
            AnalysisStatus status,
            DetectionStats detectionStats,
            List<SecuritySignal> signals
    ) {
        return evaluate(new VerdictEvidenceContext(
                status,
                detectionStats,
                status == AnalysisStatus.COMPLETED ? Instant.now() : null,
                signals,
                true,
                List.of(),
                Instant.now()
        ));
    }
}
