package com.phishbust.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties for the Phase 6 AI/ML integration foundation.
 *
 * <p>Disabled by default ({@code enabled=false}) until the external AI team contract
 * (endpoint, input/output schema, authentication, and model versioning) is finalized.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.integration.ai")
public record AiIntegrationProperties(
        boolean enabled,
        String baseUrl,
        @NotNull Duration connectTimeout,
        @NotNull Duration responseTimeout,
        String expectedModelVersion,
        boolean allowUncalibratedCleanEvidence
) {

    @AssertTrue(message = "AI integration baseUrl must be configured when AI integration is enabled.")
    public boolean isBaseUrlValidWhenEnabled() {
        return !enabled || (baseUrl != null && !baseUrl.isBlank());
    }

    @AssertTrue(message = "AI integration timeout durations must be positive.")
    public boolean isTimeoutsPositive() {
        return connectTimeout != null && !connectTimeout.isNegative() && !connectTimeout.isZero()
                && responseTimeout != null && !responseTimeout.isNegative() && !responseTimeout.isZero();
    }

    public static AiIntegrationProperties disabledDefaults() {
        return new AiIntegrationProperties(
                false,
                "",
                Duration.ofSeconds(3),
                Duration.ofSeconds(10),
                "",
                false
        );
    }
}
