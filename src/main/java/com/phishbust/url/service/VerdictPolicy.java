package com.phishbust.url.service;

import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.url.domain.model.DetectionStats;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.domain.model.VerdictEvaluation;
import java.util.List;

/**
 * Extension point for evaluating final user-facing decisions and risk levels from threat
 * intelligence statistics and future security signals (lexical analysis, typosquatting, AI/ML).
 */
public interface VerdictPolicy {

    /**
     * Stable version identifier for this policy implementation (e.g., {@code v1-conservative}).
     * Enables future phases to detect and re-evaluate cached records evaluated under older policies.
     */
    String policyVersion();

    /**
     * Evaluates a decision and optional risk level from the current analysis state and evidence.
     *
     * @param status current lifecycle status of the analysis
     * @param detectionStats provider-agnostic detection statistics (may be null or empty)
     * @param signals additional security signals from future modules (may be empty)
     * @return the evaluated decision, risk level, reason, and policy version
     */
    VerdictEvaluation evaluate(
            AnalysisStatus status,
            DetectionStats detectionStats,
            List<SecuritySignal> signals
    );
}
