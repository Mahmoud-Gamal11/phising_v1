package com.phishbust.common.response;

/**
 * Represents a single validation failure on a request field or parameter.
 */
public record FieldValidationError(
        String field,
        String message
) {
}
