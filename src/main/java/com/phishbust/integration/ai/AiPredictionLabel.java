package com.phishbust.integration.ai;

/**
 * Normalized internal AI/ML prediction labels independent of external model wire formats.
 */
public enum AiPredictionLabel {
    BENIGN,
    SUSPICIOUS,
    MALICIOUS,
    UNKNOWN
}
