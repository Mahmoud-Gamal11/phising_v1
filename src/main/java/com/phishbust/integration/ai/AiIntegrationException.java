package com.phishbust.integration.ai;

import java.util.Objects;

/**
 * Safe internal exception raised when an AI/ML provider encounters an operational,
 * transport, or contract validation failure. Never includes raw URLs or secrets.
 */
public class AiIntegrationException extends RuntimeException {

    private final AiErrorCode errorCode;

    public AiIntegrationException(AiErrorCode errorCode, String message) {
        super(message);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
    }

    public AiIntegrationException(AiErrorCode errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
    }

    public AiErrorCode getErrorCode() {
        return errorCode;
    }
}
