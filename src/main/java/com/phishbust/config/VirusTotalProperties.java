package com.phishbust.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties for the VirusTotal API v3 threat intelligence integration.
 * The API key must always be provided via environment variables ({@code VIRUSTOTAL_API_KEY})
 * and is never included in {@link #toString()}.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.integration.virustotal")
public record VirusTotalProperties(
        boolean enabled,
        @NotBlank String baseUrl,
        String apiKey,
        @NotNull Duration connectTimeout,
        @NotNull Duration responseTimeout,
        @NotNull Duration pollInterval,
        @Min(1) int maxPollAttempts,
        @Min(0) int maxRetries,
        @NotNull Duration retryBackoff
) {

    public VirusTotalProperties {
        baseUrl = baseUrl == null ? "" : baseUrl.trim();
        apiKey = apiKey == null ? "" : apiKey.trim();
    }

    /**
     * Fails application startup safely if VirusTotal is enabled without an API key.
     */
    @AssertTrue(message = "VirusTotal API key (VIRUSTOTAL_API_KEY) must be configured when VirusTotal integration is enabled.")
    public boolean isApiKeyValidWhenEnabled() {
        return !enabled || (apiKey != null && !apiKey.isBlank());
    }

    @AssertTrue(message = "VirusTotal timeout and polling durations must be positive, and retryBackoff must be non-negative.")
    public boolean isDurationsValid() {
        return connectTimeout != null && !connectTimeout.isNegative() && !connectTimeout.isZero()
                && responseTimeout != null && !responseTimeout.isNegative() && !responseTimeout.isZero()
                && pollInterval != null && !pollInterval.isNegative() && !pollInterval.isZero()
                && retryBackoff != null && !retryBackoff.isNegative();
    }

    @Override
    public String toString() {
        return "VirusTotalProperties["
                + "enabled=" + enabled
                + ", baseUrl=" + baseUrl
                + ", apiKey=" + (apiKey == null || apiKey.isBlank() ? "<empty>" : "[REDACTED]")
                + ", connectTimeout=" + connectTimeout
                + ", responseTimeout=" + responseTimeout
                + ", pollInterval=" + pollInterval
                + ", maxPollAttempts=" + maxPollAttempts
                + ", maxRetries=" + maxRetries
                + ", retryBackoff=" + retryBackoff
                + "]";
    }
}
