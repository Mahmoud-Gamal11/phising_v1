package com.phishbust.config;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class AiIntegrationPropertiesValidationTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    void passesWhenDisabledWithEmptyBaseUrl() {
        assertThat(validator.validate(AiIntegrationProperties.disabledDefaults())).isEmpty();
    }

    @Test
    void failsWhenEnabledWithoutBaseUrlOrWithNonPositiveTimeout() {
        AiIntegrationProperties missingBaseUrl = new AiIntegrationProperties(
                true, "", Duration.ofSeconds(3), Duration.ofSeconds(10), "", false
        );
        assertThat(validator.validate(missingBaseUrl)).isNotEmpty();

        AiIntegrationProperties zeroTimeout = new AiIntegrationProperties(
                false, "", Duration.ZERO, Duration.ofSeconds(10), "", false
        );
        assertThat(validator.validate(zeroTimeout)).isNotEmpty();
    }
}
