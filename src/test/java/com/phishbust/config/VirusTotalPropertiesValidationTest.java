package com.phishbust.config;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;

class VirusTotalPropertiesValidationTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    void failsValidationWhenEnabledWithoutApiKey() {
        VirusTotalProperties props = new VirusTotalProperties(
                true,
                "https://www.virustotal.com/api/v3",
                "",
                Duration.ofSeconds(5),
                Duration.ofSeconds(15),
                Duration.ofSeconds(5),
                6,
                1,
                Duration.ofMillis(500)
        );

        Set<ConstraintViolation<VirusTotalProperties>> violations = validator.validate(props);
        assertThat(violations).isNotEmpty();
        assertThat(violations.iterator().next().getMessage()).contains("VIRUSTOTAL_API_KEY");
    }

    @Test
    void passesValidationWhenDisabledWithoutApiKey() {
        VirusTotalProperties props = new VirusTotalProperties(
                false,
                "https://www.virustotal.com/api/v3",
                "",
                Duration.ofSeconds(5),
                Duration.ofSeconds(15),
                Duration.ofSeconds(5),
                6,
                1,
                Duration.ofMillis(500)
        );

        assertThat(validator.validate(props)).isEmpty();
    }

    @Test
    void redactsApiKeyInToString() {
        VirusTotalProperties props = new VirusTotalProperties(
                true,
                "https://www.virustotal.com/api/v3",
                "super-secret-vt-key-12345",
                Duration.ofSeconds(5),
                Duration.ofSeconds(15),
                Duration.ofSeconds(5),
                6,
                1,
                Duration.ofMillis(500)
        );

        assertThat(props.toString())
                .doesNotContain("super-secret-vt-key-12345")
                .contains("[REDACTED]");
    }

    @Test
    void failsValidationWhenTimeoutsAreZeroOrNegative() {
        VirusTotalProperties props = new VirusTotalProperties(
                false,
                "https://www.virustotal.com/api/v3",
                "",
                Duration.ZERO,
                Duration.ofSeconds(15),
                Duration.ofSeconds(5),
                6,
                1,
                Duration.ofMillis(500)
        );

        assertThat(validator.validate(props)).isNotEmpty();
    }
}
