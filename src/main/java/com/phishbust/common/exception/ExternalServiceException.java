package com.phishbust.common.exception;

import org.springframework.http.HttpStatus;

/**
 * Raised when an external threat intelligence or third-party service fails or is unreachable.
 */
public class ExternalServiceException extends PhishBustException {

    public ExternalServiceException(String message) {
        super(HttpStatus.BAD_GATEWAY, "EXTERNAL_SERVICE_ERROR", message);
    }

    public ExternalServiceException(String message, Throwable cause) {
        super(HttpStatus.BAD_GATEWAY, "EXTERNAL_SERVICE_ERROR", message, cause);
    }
}
