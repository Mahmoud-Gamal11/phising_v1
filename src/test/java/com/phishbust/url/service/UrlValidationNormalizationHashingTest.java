package com.phishbust.url.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.phishbust.common.exception.InvalidRequestException;
import com.phishbust.config.UrlAnalysisProperties;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class UrlValidationNormalizationHashingTest {

    private UrlValidator validator;
    private UrlNormalizer normalizer;
    private UrlHasher hasher;

    @BeforeEach
    void setUp() {
        UrlAnalysisProperties properties = new UrlAnalysisProperties(
                Duration.ofHours(24),
                Duration.ofMinutes(15),
                Duration.ofMinutes(10),
                2048
        );
        validator = new UrlValidator(properties);
        normalizer = new UrlNormalizer();
        hasher = new UrlHasher();
    }

    @Test
    void rejectsNullAndBlankUrls() {
        assertThatThrownBy(() -> validator.validate(null)).isInstanceOf(InvalidRequestException.class);
        assertThatThrownBy(() -> validator.validate("")).isInstanceOf(InvalidRequestException.class);
        assertThatThrownBy(() -> validator.validate("   ")).isInstanceOf(InvalidRequestException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<h1>phish</h1>",
            "ftp://example.com/file",
            "not-a-url",
            "http://",
            "https://example.com:99999/path",
            "https://example.com/has space",
            "https://exa mple.com"
    })
    void rejectsUnsupportedSchemesAndMalformedUris(String invalidUrl) {
        assertThatThrownBy(() -> validator.validate(invalidUrl))
                .isInstanceOf(InvalidRequestException.class);
    }

    @Test
    void rejectsUrlsExceedingConfiguredMaxLength() {
        String tooLong = "https://example.com/" + "a".repeat(2035);
        assertThat(tooLong.length()).isGreaterThan(2048);
        assertThatThrownBy(() -> validator.validate(tooLong))
                .isInstanceOf(InvalidRequestException.class)
                .hasMessageContaining("2048");
    }

    @Test
    void normalizesSchemeHostCasingDefaultPortsAndIdnWhilePreservingSecurityComponents() {
        String validated1 = validator.validate("  HTTPS://EXAMPLE.COM:443/Login/?ref=abc&token=1#section  ");
        String normalized1 = normalizer.normalize(validated1);
        assertThat(normalized1).isEqualTo("https://example.com/Login/?ref=abc&token=1#section");

        String validated2 = validator.validate("HTTP://Example.COM:80/path");
        assertThat(normalizer.normalize(validated2)).isEqualTo("http://example.com/path");

        String nonDefaultPort = validator.validate("https://Example.COM:8443/path?a=1");
        assertThat(normalizer.normalize(nonDefaultPort)).isEqualTo("https://example.com:8443/path?a=1");

        String idn = validator.validate("https://MÜNCHEN.de/login?id=5");
        assertThat(normalizer.normalize(idn)).isEqualTo("https://xn--mnchen-3ya.de/login?id=5");
    }

    @Test
    void generatesDeterministicSha256Hashes() {
        // Known SHA-256 of "https://example.com"
        String hash = hasher.sha256Hex("https://example.com");
        assertThat(hash)
                .hasSize(64)
                .isEqualTo("100680ad546ce6a577f42f52df33b4cfdca756859e664b8d7de329b150d09ce9");

        String n1 = normalizer.normalize(validator.validate("HTTPS://EXAMPLE.COM:443/login?a=1"));
        String n2 = normalizer.normalize(validator.validate("https://example.com/login?a=1"));
        assertThat(hasher.sha256Hex(n1)).isEqualTo(hasher.sha256Hex(n2));

        String differentQuery = normalizer.normalize(validator.validate("https://example.com/login?a=2"));
        assertThat(hasher.sha256Hex(n1)).isNotEqualTo(hasher.sha256Hex(differentQuery));
    }
}
