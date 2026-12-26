package com.phishbust.url.dto.request;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request payload for submitting a URL for phishing analysis.
 * Detailed URI syntax, scheme allowlisting (HTTP/HTTPS), and IDN validation are enforced
 * server-side by {@link com.phishbust.url.service.UrlValidator}.
 */
@Schema(description = "Request payload containing a URL to analyze")
public record UrlAnalysisRequest(
        @Schema(description = "Absolute HTTP or HTTPS URL to analyze", example = "https://example.com/login")
        @NotBlank(message = "URL must not be blank.")
        @Size(max = 2048, message = "URL must not exceed 2048 characters.")
        String url
) {
}
