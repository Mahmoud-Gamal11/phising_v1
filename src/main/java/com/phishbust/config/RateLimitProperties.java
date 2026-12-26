package com.phishbust.config;

import jakarta.validation.constraints.Min;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties for API rate limiting and trusted reverse-proxy client IP resolution.
 *
 * <p>Proxy trust model: {@code X-Forwarded-For} is NEVER trusted unless
 * {@code trustForwardedHeaders} is {@code true} AND the direct servlet {@code remoteAddr}
 * matches an entry in {@code trustedProxies}.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.rate-limit")
public record RateLimitProperties(
        boolean enabled,
        @Min(1) int requestsPerMinute,
        @Min(1) int burstCapacity,
        @Min(1) int maxBuckets,
        boolean trustForwardedHeaders,
        List<String> trustedProxies
) {

    public static final int DEFAULT_MAX_BUCKETS = 10_000;

    public RateLimitProperties {
        trustedProxies = trustedProxies == null ? List.of() : List.copyOf(trustedProxies);
    }
}
