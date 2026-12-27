package com.phishbust.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Validated configuration properties for the bounded URL analysis background thread pool.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.url-analysis.async")
public record AsyncAnalysisProperties(
        @Min(1) int corePoolSize,
        @Min(1) int maxPoolSize,
        @Min(1) int queueCapacity,
        @NotBlank String threadNamePrefix,
        @Min(0) int awaitTerminationSeconds
) {

    @AssertTrue(message = "Async executor maxPoolSize must be greater than or equal to corePoolSize.")
    public boolean isMaxPoolSizeValid() {
        return maxPoolSize >= corePoolSize;
    }

    public static AsyncAnalysisProperties defaults() {
        return new AsyncAnalysisProperties(4, 8, 100, "phishbust-analysis-", 30);
    }
}
