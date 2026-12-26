package com.phishbust.integration.threatintel;

import org.springframework.http.HttpStatus;

/**
 * Provider-agnostic error categories for external threat intelligence operations.
 */
public enum ThreatIntelligenceErrorCode {

    PROVIDER_DISABLED(HttpStatus.SERVICE_UNAVAILABLE, false),
    CONFIGURATION_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, false),
    INVALID_API_KEY(HttpStatus.BAD_GATEWAY, false),
    BAD_REQUEST(HttpStatus.BAD_REQUEST, false),
    ACCESS_FORBIDDEN(HttpStatus.BAD_GATEWAY, false),
    NOT_FOUND(HttpStatus.NOT_FOUND, false),
    RATE_LIMITED(HttpStatus.TOO_MANY_REQUESTS, false),
    PROVIDER_SERVER_ERROR(HttpStatus.BAD_GATEWAY, true),
    CONNECTION_TIMEOUT(HttpStatus.GATEWAY_TIMEOUT, true),
    RESPONSE_TIMEOUT(HttpStatus.GATEWAY_TIMEOUT, true),
    MALFORMED_RESPONSE(HttpStatus.BAD_GATEWAY, false),
    UNEXPECTED_ERROR(HttpStatus.BAD_GATEWAY, false);

    private final HttpStatus httpStatus;
    private final boolean retryable;

    ThreatIntelligenceErrorCode(HttpStatus httpStatus, boolean retryable) {
        this.httpStatus = httpStatus;
        this.retryable = retryable;
    }

    public HttpStatus getHttpStatus() {
        return httpStatus;
    }

    public boolean isRetryable() {
        return retryable;
    }
}
