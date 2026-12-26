package com.phishbust.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties for URL analysis validation, caching, and in-progress timeout behavior.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.url-analysis")
public record UrlAnalysisProperties(
        @NotNull Duration cacheTtl,
        @NotNull Duration failedCacheTtl,
        @NotNull Duration pendingTimeout,
        @Min(1) int maxUrlLength
) {

    @AssertTrue(message = "URL analysis cache and pending timeout durations must be positive.")
    public boolean isDurationsPositive() {
        return cacheTtl != null && !cacheTtl.isNegative() && !cacheTtl.isZero()
                && failedCacheTtl != null && !failedCacheTtl.isNegative() && !failedCacheTtl.isZero()
                && pendingTimeout != null && !pendingTimeout.isNegative() && !pendingTimeout.isZero();
    }
}
