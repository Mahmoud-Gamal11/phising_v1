package com.phishbust.integration.ai;

/**
 * Typed failure categories for AI/ML integration operations.
 */
public enum AiErrorCode {
    DISABLED,
    PROVIDER_UNAVAILABLE,
    CONNECTION_TIMEOUT,
    RESPONSE_TIMEOUT,
    NETWORK_ERROR,
    HTTP_ERROR,
    INVALID_RESPONSE,
    MISSING_PREDICTION,
    INVALID_CONFIDENCE,
    UNSUPPORTED_MODEL_VERSION,
    UNEXPECTED_ERROR
}
