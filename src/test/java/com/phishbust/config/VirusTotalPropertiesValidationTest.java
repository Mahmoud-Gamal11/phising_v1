package com.phishbust.config;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

class VirusTotalPropertiesValidationTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();
    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(PropertiesTestConfig.class);

    @Configuration
    @EnableConfigurationProperties(VirusTotalProperties.class)
    static class PropertiesTestConfig {
    }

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

    @Test
    void bindsEnabledConfigurationFromSpringPropertiesAndTrimsApiKey() {
        contextRunner.withPropertyValues(
                        "phishbust.integration.virustotal.enabled=true",
                        "phishbust.integration.virustotal.base-url= https://www.virustotal.com/api/v3 ",
                        "phishbust.integration.virustotal.api-key= mock-key-123 ",
                        "phishbust.integration.virustotal.connect-timeout=5s",
                        "phishbust.integration.virustotal.response-timeout=15s",
                        "phishbust.integration.virustotal.poll-interval=5s",
                        "phishbust.integration.virustotal.max-poll-attempts=6",
                        "phishbust.integration.virustotal.max-retries=1",
                        "phishbust.integration.virustotal.retry-backoff=500ms"
                )
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    VirusTotalProperties bound = context.getBean(VirusTotalProperties.class);
                    assertThat(bound.enabled()).isTrue();
                    assertThat(bound.baseUrl()).isEqualTo("https://www.virustotal.com/api/v3");
                    assertThat(bound.apiKey()).isEqualTo("mock-key-123");
                });
    }

    @Test
    void failsSpringContextStartupWhenEnabledWithoutApiKey() {
        contextRunner.withPropertyValues(
                        "phishbust.integration.virustotal.enabled=true",
                        "phishbust.integration.virustotal.base-url=https://www.virustotal.com/api/v3",
                        "phishbust.integration.virustotal.api-key=",
                        "phishbust.integration.virustotal.connect-timeout=5s",
                        "phishbust.integration.virustotal.response-timeout=15s",
                        "phishbust.integration.virustotal.poll-interval=5s",
                        "phishbust.integration.virustotal.max-poll-attempts=6",
                        "phishbust.integration.virustotal.max-retries=1",
                        "phishbust.integration.virustotal.retry-backoff=500ms"
                )
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasStackTraceContaining("VIRUSTOTAL_API_KEY");
                });
    }
}
