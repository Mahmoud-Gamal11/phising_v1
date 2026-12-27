package com.phishbust.integration.ai;

import java.time.Instant;

/**
 * Normalized internal representation of an AI/ML inference outcome.
 *
 * <p>{@code score} is intentionally NOT assumed to be a calibrated probability unless
 * {@code calibratedProbability} is explicitly {@code true}.
 */
public record AiAnalysisResult(
        AiPredictionLabel label,
        Double score,
        boolean calibratedProbability,
        String modelVersion,
        Instant analyzedAt,
        String explanation
) {
}
