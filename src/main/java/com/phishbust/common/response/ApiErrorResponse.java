package com.phishbust.common.response;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;

/**
 * Standard error response envelope returned by all REST endpoints and security handlers.
 */
@Schema(description = "Standard error response envelope returned by all endpoints and security filters")
@JsonInclude(JsonInclude.Include.NON_EMPTY)
public record ApiErrorResponse(
        @Schema(description = "UTC timestamp when the error occurred")
        Instant timestamp,
        @Schema(description = "HTTP status code", example = "400")
        int status,
        @Schema(description = "HTTP status reason phrase", example = "Bad Request")
        String error,
        @Schema(description = "Stable machine-readable application error code", example = "VALIDATION_ERROR")
        String code,
        @Schema(description = "Client-safe error description without internal details", example = "Request validation failed.")
        String message,
        @Schema(description = "Request path that triggered the error", example = "/api/v1/urls/analyze")
        String path,
        @Schema(description = "Field-level validation errors when code is VALIDATION_ERROR")
        List<FieldValidationError> fieldErrors
) {

    public ApiErrorResponse {
        fieldErrors = fieldErrors == null ? List.of() : List.copyOf(fieldErrors);
    }

    public static ApiErrorResponse of(HttpStatus status, String code, String message, String path) {
        return new ApiErrorResponse(
                Instant.now(),
                status.value(),
                status.getReasonPhrase(),
                code,
                message,
                path,
                List.of()
        );
    }

    public static ApiErrorResponse ofValidation(
            String message,
            String path,
            List<FieldValidationError> fieldErrors
    ) {
        HttpStatus status = HttpStatus.BAD_REQUEST;
        return new ApiErrorResponse(
                Instant.now(),
                status.value(),
                status.getReasonPhrase(),
                "VALIDATION_ERROR",
                message,
                path,
                fieldErrors
        );
    }
}
