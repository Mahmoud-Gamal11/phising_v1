package com.phishbust.url.lexical;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.extractor.ExcessiveSubdomainsExtractor;
import com.phishbust.url.lexical.extractor.HostnameCharacteristicsExtractor;
import com.phishbust.url.lexical.extractor.IpAddressHostExtractor;
import com.phishbust.url.lexical.extractor.SuspiciousKeywordExtractor;
import com.phishbust.url.lexical.extractor.UrlAuthorityStructureExtractor;
import com.phishbust.url.lexical.extractor.UrlEncodingObfuscationExtractor;
import com.phishbust.url.lexical.extractor.UrlLengthExtractor;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class LexicalAnalysisEngineTest {

    @Test
    void executesAllExtractorsInDeterministicOrderAndReturnsEmptyForCleanUrl() {
        LexicalAnalysisProperties props = LexicalAnalysisProperties.defaults();
        LexicalAnalysisEngine engine = new LexicalAnalysisEngine(List.of(
                new UrlAuthorityStructureExtractor(),
                new IpAddressHostExtractor(),
                new SuspiciousKeywordExtractor(props),
                new UrlLengthExtractor(props),
                new ExcessiveSubdomainsExtractor(props),
                new UrlEncodingObfuscationExtractor(props),
                new HostnameCharacteristicsExtractor(props)
        ), props);

        assertThat(engine.analyze("https://example.com/about")).isEmpty();

        List<SecuritySignal> signals = engine.analyze("http://user@192.168.1.50/login?verify=1");
        assertThat(signals).extracting(SecuritySignal::code)
                .containsExactly(
                        IpAddressHostExtractor.SIGNAL_CODE,
                        SuspiciousKeywordExtractor.SIGNAL_CODE,
                        UrlAuthorityStructureExtractor.URL_CONTAINS_USERINFO
                );
    }

    @Test
    void deduplicatesSignalsByCodeAndIsolatesThrowingExtractors() {
        LexicalAnalysisProperties props = LexicalAnalysisProperties.defaults();
        LexicalSignalExtractor dup1 = (parsed, ts) -> List.of(new SecuritySignal(
                "DUP_CODE", AnalysisSource.LEXICAL_ANALYSIS, SignalSeverity.LOW, "First", ts
        ));
        LexicalSignalExtractor dup2 = (parsed, ts) -> List.of(new SecuritySignal(
                "DUP_CODE", AnalysisSource.LEXICAL_ANALYSIS, SignalSeverity.HIGH, "Second", ts
        ));
        LexicalSignalExtractor failing = (parsed, ts) -> {
            throw new IllegalStateException("Simulated extractor error");
        };

        LexicalAnalysisEngine engine = new LexicalAnalysisEngine(List.of(failing, dup1, dup2), props);
        List<SecuritySignal> signals = engine.analyze("https://example.com");

        assertThat(signals).hasSize(1);
        assertThat(signals.getFirst().code()).isEqualTo("DUP_CODE");
    }

    @Test
    void returnsEmptyWhenDisabledOrMalformedInput() {
        LexicalAnalysisProperties disabled = new LexicalAnalysisProperties(
                false, 100, 3, 50, 3, 5, 0.15, List.of("login"), List.of("co.uk")
        );
        LexicalAnalysisEngine disabledEngine = new LexicalAnalysisEngine(
                List.of(new IpAddressHostExtractor()), disabled
        );
        assertThat(disabledEngine.analyze("http://192.168.1.1/login")).isEmpty();

        LexicalAnalysisEngine enabledEngine = new LexicalAnalysisEngine(
                List.of(new IpAddressHostExtractor()), LexicalAnalysisProperties.defaults()
        );
        assertThat(enabledEngine.analyze(null)).isEmpty();
        assertThat(enabledEngine.analyze("   ")).isEmpty();
        assertThat(enabledEngine.analyze("not-a-valid-url")).isEmpty();
    }
}
