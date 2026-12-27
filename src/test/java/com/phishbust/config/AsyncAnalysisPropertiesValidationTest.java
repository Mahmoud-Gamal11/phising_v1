package com.phishbust.config;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;

class AsyncAnalysisPropertiesValidationTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    void passesWithValidDefaults() {
        assertThat(validator.validate(AsyncAnalysisProperties.defaults())).isEmpty();
    }

    @Test
    void rejectsInvalidPoolSizingAndBlankThreadPrefix() {
        AsyncAnalysisProperties maxLessThanCore = new AsyncAnalysisProperties(8, 4, 50, "phishbust-", 10);
        assertThat(validator.validate(maxLessThanCore)).isNotEmpty();

        AsyncAnalysisProperties zeroQueue = new AsyncAnalysisProperties(2, 4, 0, "phishbust-", 10);
        assertThat(validator.validate(zeroQueue)).isNotEmpty();

        AsyncAnalysisProperties blankPrefix = new AsyncAnalysisProperties(2, 4, 10, "  ", 10);
        assertThat(validator.validate(blankPrefix)).isNotEmpty();
    }
}
