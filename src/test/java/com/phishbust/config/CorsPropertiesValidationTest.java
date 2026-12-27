package com.phishbust.config;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class CorsPropertiesValidationTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    void acceptsExplicitOriginsIncludingChromeExtensionAndDefaultsExposedHeaders() {
        CorsProperties properties = new CorsProperties(
                List.of("http://localhost:3000", "chrome-extension://abcdefghijklmnopabcdefghijklmnop"),
                List.of("GET", "POST", "OPTIONS"),
                List.of("Authorization", "Content-Type"),
                List.of(),
                true,
                Duration.ofHours(1)
        );

        Set<ConstraintViolation<CorsProperties>> violations = validator.validate(properties);
        assertThat(violations).isEmpty();
        assertThat(properties.exposedHeaders())
                .containsExactly("Location", "Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining");
    }

    @Test
    void rejectsWildcardOriginWhenAllowCredentialsIsTrue() {
        CorsProperties wildcardWithCredentials = new CorsProperties(
                List.of("*"),
                List.of("GET", "POST"),
                List.of("Content-Type"),
                List.of("Location"),
                true,
                Duration.ofMinutes(30)
        );

        Set<ConstraintViolation<CorsProperties>> violations = validator.validate(wildcardWithCredentials);
        assertThat(violations).isNotEmpty();
        assertThat(violations).anyMatch(v -> v.getMessage().contains("wildcard"));
    }
}
