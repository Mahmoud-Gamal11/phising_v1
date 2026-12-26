package com.phishbust.common.exception;

import org.springframework.http.HttpStatus;

/**
 * Base runtime exception for domain and application errors in PhishBust.
 */
public class PhishBustException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    public PhishBustException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public PhishBustException(HttpStatus status, String code, String message, Throwable cause) {
        super(message, cause);
        this.status = status;
        this.code = code;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getCode() {
        return code;
    }
}
