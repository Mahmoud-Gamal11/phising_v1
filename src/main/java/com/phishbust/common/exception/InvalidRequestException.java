package com.phishbust.common.exception;

import org.springframework.http.HttpStatus;

/**
 * Raised when a client supplies an invalid or malformed request.
 */
public class InvalidRequestException extends PhishBustException {

    public InvalidRequestException(String message) {
        super(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", message);
    }
}
