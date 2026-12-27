package com.phishbust.common.response;

import io.swagger.v3.oas.annotations.media.Schema;

/**
 * Represents a single validation failure on a request field or parameter.
 */
@Schema(description = "Field-level validation error detail")
public record FieldValidationError(
        @Schema(description = "Name of the invalid request field or parameter", example = "url")
        String field,
        @Schema(description = "Validation error message for this field", example = "URL must not be blank.")
        String message
) {
}
