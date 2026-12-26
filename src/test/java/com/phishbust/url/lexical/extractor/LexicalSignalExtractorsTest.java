package com.phishbust.url.lexical.extractor;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.ParsedUrl;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class LexicalSignalExtractorsTest {

    private static final Instant NOW = Instant.parse("2026-12-26T00:00:00Z");
    private final LexicalAnalysisProperties props = LexicalAnalysisProperties.defaults();

    @Test
    void detectsIpv4AndIpv6HostsWithoutFalsePositivesOnDomains() {
        IpAddressHostExtractor extractor = new IpAddressHostExtractor();

        List<SecuritySignal> ipv4 = extractor.extract(ParsedUrl.parse("http://192.168.1.10/login").orElseThrow(), NOW);
        assertThat(ipv4).hasSize(1);
        assertThat(ipv4.getFirst().code()).isEqualTo(IpAddressHostExtractor.SIGNAL_CODE);
        assertThat(ipv4.getFirst().severity()).isEqualTo(SignalSeverity.MEDIUM);
        assertThat(ipv4.getFirst().source()).isEqualTo(AnalysisSource.LEXICAL_ANALYSIS);

        List<SecuritySignal> ipv6 = extractor.extract(ParsedUrl.parse("http://[2001:db8::1]:8080/a").orElseThrow(), NOW);
        assertThat(ipv6).hasSize(1);
        assertThat(ipv6.getFirst().code()).isEqualTo(IpAddressHostExtractor.SIGNAL_CODE);

        assertThat(extractor.extract(ParsedUrl.parse("https://example.com").orElseThrow(), NOW)).isEmpty();
        assertThat(extractor.extract(ParsedUrl.parse("https://999.1.2.3.example.com").orElseThrow(), NOW)).isEmpty();
    }

    @Test
    void detectsUnusualUrlLengthAtBoundary() {
        UrlLengthExtractor extractor = new UrlLengthExtractor(props);

        String exactBoundary = "https://example.com/" + "a".repeat(80); // length 100
        assertThat(exactBoundary).hasSize(100);
        assertThat(extractor.extract(ParsedUrl.parse(exactBoundary).orElseThrow(), NOW)).isEmpty();

        String overBoundary = exactBoundary + "b"; // length 101
        List<SecuritySignal> signals = extractor.extract(ParsedUrl.parse(overBoundary).orElseThrow(), NOW);
        assertThat(signals).hasSize(1);
        assertThat(signals.getFirst().code()).isEqualTo(UrlLengthExtractor.SIGNAL_CODE);
        assertThat(signals.getFirst().severity()).isEqualTo(SignalSeverity.LOW);
    }

    @Test
    void detectsSuspiciousKeywordsCaseInsensitivelyWithoutLeakingQueryValues() {
        SuspiciousKeywordExtractor extractor = new SuspiciousKeywordExtractor(props);

        ParsedUrl oneMatch = ParsedUrl.parse("https://example.com/LOGIN?session=super_secret_token_999").orElseThrow();
        List<SecuritySignal> s1 = extractor.extract(oneMatch, NOW);
        assertThat(s1).hasSize(1);
        assertThat(s1.getFirst().code()).isEqualTo(SuspiciousKeywordExtractor.SIGNAL_CODE);
        assertThat(s1.getFirst().severity()).isEqualTo(SignalSeverity.LOW);
        assertThat(s1.getFirst().description()).doesNotContain("super_secret_token_999");

        ParsedUrl multiMatch = ParsedUrl.parse("https://example.com/account/verify?action=password").orElseThrow();
        List<SecuritySignal> s2 = extractor.extract(multiMatch, NOW);
        assertThat(s2).hasSize(1);
        assertThat(s2.getFirst().severity()).isEqualTo(SignalSeverity.MEDIUM);

        assertThat(extractor.extract(ParsedUrl.parse("https://example.com/docs/getting-started").orElseThrow(), NOW)).isEmpty();
    }

    @Test
    void detectsExcessiveSubdomainsRespectingMultiPartPublicSuffixes() {
        ExcessiveSubdomainsExtractor extractor = new ExcessiveSubdomainsExtractor(props);

        // a.b.c.example.co.uk -> 3 subdomains (at boundary, not excessive)
        ParsedUrl coUkBoundary = ParsedUrl.parse("https://a.b.c.example.co.uk/home").orElseThrow();
        assertThat(extractor.extract(coUkBoundary, NOW)).isEmpty();

        // a.b.c.d.example.co.uk -> 4 subdomains (exceeds 3)
        ParsedUrl coUkExcessive = ParsedUrl.parse("https://a.b.c.d.example.co.uk/home").orElseThrow();
        List<SecuritySignal> signals = extractor.extract(coUkExcessive, NOW);
        assertThat(signals).hasSize(1);
        assertThat(signals.getFirst().code()).isEqualTo(ExcessiveSubdomainsExtractor.SIGNAL_CODE);

        // IPv4 and localhost skipped
        assertThat(extractor.extract(ParsedUrl.parse("http://10.0.0.1/test").orElseThrow(), NOW)).isEmpty();
        assertThat(extractor.extract(ParsedUrl.parse("http://localhost:8080/test").orElseThrow(), NOW)).isEmpty();
    }

    @Test
    void detectsEncodingObfuscationSafely() {
        UrlEncodingObfuscationExtractor extractor = new UrlEncodingObfuscationExtractor(props);

        ParsedUrl controlChar = ParsedUrl.parse("https://example.com/a%00b").orElseThrow();
        assertThat(extractor.extract(controlChar, NOW))
                .extracting(SecuritySignal::code)
                .contains(UrlEncodingObfuscationExtractor.ENCODED_CONTROL_CHARACTERS);

        ParsedUrl doubleEncoded = ParsedUrl.parse("https://example.com/%252Fadmin").orElseThrow();
        assertThat(extractor.extract(doubleEncoded, NOW))
                .extracting(SecuritySignal::code)
                .contains(UrlEncodingObfuscationExtractor.POSSIBLE_DOUBLE_ENCODING);

        ParsedUrl heavyEncoding = ParsedUrl.parse("https://example.com/%61%62%63%64%65%66").orElseThrow();
        assertThat(extractor.extract(heavyEncoding, NOW))
                .extracting(SecuritySignal::code)
                .contains(UrlEncodingObfuscationExtractor.EXCESSIVE_PERCENT_ENCODING);

        ParsedUrl normalUrl = ParsedUrl.parse("https://example.com/search?q=hello%20world").orElseThrow();
        assertThat(extractor.extract(normalUrl, NOW)).isEmpty();
    }

    @Test
    void detectsHostnameCharacteristicsWithoutPenalizingOrdinaryIdnHyphens() {
        HostnameCharacteristicsExtractor extractor = new HostnameCharacteristicsExtractor(props);

        // Ordinary IDN should emit only INFO PUNYCODE_HOSTNAME (not EXCESSIVE_HYPHENS)
        ParsedUrl idn = ParsedUrl.parse("https://münchen.de/info").orElseThrow();
        List<SecuritySignal> idnSignals = extractor.extract(idn, NOW);
        assertThat(idnSignals).extracting(SecuritySignal::code)
                .containsExactly(HostnameCharacteristicsExtractor.PUNYCODE_HOSTNAME);
        assertThat(idnSignals.getFirst().severity()).isEqualTo(SignalSeverity.INFO);

        // Excessive hyphens + long hostname
        ParsedUrl suspiciousHost = ParsedUrl.parse(
                "https://secure-account-verify-update-billing-portal-support-team.example.com"
        ).orElseThrow();
        assertThat(extractor.extract(suspiciousHost, NOW))
                .extracting(SecuritySignal::code)
                .contains(
                        HostnameCharacteristicsExtractor.UNUSUAL_HOSTNAME_LENGTH,
                        HostnameCharacteristicsExtractor.EXCESSIVE_HYPHENS
                );
    }

    @Test
    void detectsUserInfoAndEmbeddedSchemeWithoutExposingCredentials() {
        UrlAuthorityStructureExtractor extractor = new UrlAuthorityStructureExtractor();

        ParsedUrl userInfo = ParsedUrl.parse("https://trusted.com:mySecretPass@evil.test/login").orElseThrow();
        List<SecuritySignal> signals = extractor.extract(userInfo, NOW);
        assertThat(signals).extracting(SecuritySignal::code)
                .containsExactly(UrlAuthorityStructureExtractor.URL_CONTAINS_USERINFO);
        assertThat(signals.getFirst().severity()).isEqualTo(SignalSeverity.HIGH);
        assertThat(signals.getFirst().description()).doesNotContain("mySecretPass");

        ParsedUrl embeddedScheme = ParsedUrl.parse("https://evil.test/https://bank.example.com/login").orElseThrow();
        assertThat(extractor.extract(embeddedScheme, NOW))
                .extracting(SecuritySignal::code)
                .containsExactly(UrlAuthorityStructureExtractor.SUSPICIOUS_AUTHORITY_STRUCTURE);

        assertThat(extractor.extract(ParsedUrl.parse("https://example.com:8443/app?next=home").orElseThrow(), NOW))
                .isEmpty();
    }

    @Test
    void legitimateUrlsProduceZeroOrOnlyLowInformationalSignals() {
        SuspiciousKeywordExtractor keywordExtractor = new SuspiciousKeywordExtractor(props);
        ExcessiveSubdomainsExtractor subdomainExtractor = new ExcessiveSubdomainsExtractor(props);
        HostnameCharacteristicsExtractor hostExtractor = new HostnameCharacteristicsExtractor(props);

        for (String cleanUrl : List.of(
                "https://github.com/spring-projects/spring-boot",
                "https://docs.spring.io/spring-boot/reference/index.html",
                "https://www.bbc.co.uk/news/world"
        )) {
            ParsedUrl parsed = ParsedUrl.parse(cleanUrl).orElseThrow();
            assertThat(keywordExtractor.extract(parsed, NOW)).isEmpty();
            assertThat(subdomainExtractor.extract(parsed, NOW)).isEmpty();
            assertThat(hostExtractor.extract(parsed, NOW)).isEmpty();
        }

        // Single legitimate keyword (e.g. /login or /payment) emits only LOW, never MEDIUM/HIGH
        ParsedUrl singleLogin = ParsedUrl.parse("https://accounts.example.com/login").orElseThrow();
        List<SecuritySignal> loginSignals = keywordExtractor.extract(singleLogin, NOW);
        assertThat(loginSignals).hasSize(1);
        assertThat(loginSignals.getFirst().severity()).isEqualTo(SignalSeverity.LOW);

        ParsedUrl singlePayment = ParsedUrl.parse("https://shop.example.com/payment").orElseThrow();
        List<SecuritySignal> paymentSignals = keywordExtractor.extract(singlePayment, NOW);
        assertThat(paymentSignals).hasSize(1);
        assertThat(paymentSignals.getFirst().severity()).isEqualTo(SignalSeverity.LOW);

        // Max-length (2048 char) URL processes cleanly and emits only LOW UNUSUAL_URL_LENGTH
        String maxLenUrl = "https://example.com/articles/" + "x".repeat(2019);
        assertThat(maxLenUrl).hasSize(2048);
        UrlLengthExtractor lengthExtractor = new UrlLengthExtractor(props);
        List<SecuritySignal> lenSignals = lengthExtractor.extract(ParsedUrl.parse(maxLenUrl).orElseThrow(), NOW);
        assertThat(lenSignals).hasSize(1);
        assertThat(lenSignals.getFirst().severity()).isEqualTo(SignalSeverity.LOW);
    }
}
