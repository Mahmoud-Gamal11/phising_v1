package com.phishbust.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties for the Phase 5 Multi-Signal Verdict Policy.
 * Safety-critical invariants (e.g. never classifying failed or malicious evidence as SAFE)
 * are enforced in code and cannot be disabled by configuration.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.url-analysis.verdict")
public record VerdictPolicyProperties(
        boolean allowSafeClassification,
        @NotNull Duration evidenceMaxAge,
        @Min(1) int minEnginesForSafe,
        @Min(2) int criticalMaliciousThreshold
) {

    @AssertTrue(message = "Verdict evidenceMaxAge duration must be positive.")
    public boolean isEvidenceMaxAgePositive() {
        return evidenceMaxAge != null && !evidenceMaxAge.isNegative() && !evidenceMaxAge.isZero();
    }

    public static VerdictPolicyProperties defaults() {
        return new VerdictPolicyProperties(true, Duration.ofHours(24), 20, 5);
    }
}
