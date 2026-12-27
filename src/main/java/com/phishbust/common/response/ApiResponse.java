package com.phishbust.common.response;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/**
 * Standard API success response envelope designed for consistency across all PhishBust modules.
 *
 * @param <T> type of the response payload
 */
@Schema(description = "Standard success response envelope")
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiResponse<T>(
        @Schema(description = "Always true for successful responses", example = "true")
        boolean success,
        @Schema(description = "Endpoint-specific response payload")
        T data,
        @Schema(description = "Optional human-readable informational message", example = "URL analysis is in progress.")
        String message,
        @Schema(description = "UTC timestamp when the response was generated")
        Instant timestamp
) {

    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<>(true, data, null, Instant.now());
    }

    public static <T> ApiResponse<T> ok(T data, String message) {
        return new ApiResponse<>(true, data, message, Instant.now());
    }
}
