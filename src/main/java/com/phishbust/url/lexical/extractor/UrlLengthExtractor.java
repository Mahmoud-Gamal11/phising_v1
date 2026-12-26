package com.phishbust.url.lexical.extractor;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.LexicalSignalExtractor;
import com.phishbust.url.lexical.ParsedUrl;
import java.time.Instant;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Detects unusually long URLs that exceed the configured lexical length threshold.
 */
@Component
public class UrlLengthExtractor implements LexicalSignalExtractor {

    public static final String SIGNAL_CODE = "UNUSUAL_URL_LENGTH";

    private final LexicalAnalysisProperties properties;

    public UrlLengthExtractor(LexicalAnalysisProperties properties) {
        this.properties = properties;
    }

    @Override
    public int order() {
        return 20;
    }

    @Override
    public List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt) {
        int length = parsedUrl.rawUrl().length();
        int threshold = properties.suspiciousUrlLengthThreshold();
        if (length > threshold) {
            return List.of(new SecuritySignal(
                    SIGNAL_CODE,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.LOW,
                    "URL length (" + length + " characters) exceeds the configured threshold of "
                            + threshold + " characters.",
                    detectedAt
            ));
        }
        return List.of();
    }
}
