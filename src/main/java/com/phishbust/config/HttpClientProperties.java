package com.phishbust.config;

import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties controlling timeouts for outbound HTTP clients.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.http")
public record HttpClientProperties(
        @NotNull Duration connectTimeout,
        @NotNull Duration readTimeout,
        @NotNull Duration writeTimeout,
        @NotNull Duration responseTimeout
) {
}
