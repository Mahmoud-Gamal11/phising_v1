package com.phishbust.common.exception;

import org.springframework.http.HttpStatus;

/**
 * Raised when a requested domain resource cannot be found.
 */
public class ResourceNotFoundException extends PhishBustException {

    public ResourceNotFoundException(String message) {
        super(HttpStatus.NOT_FOUND, "RESOURCE_NOT_FOUND", message);
    }
}
