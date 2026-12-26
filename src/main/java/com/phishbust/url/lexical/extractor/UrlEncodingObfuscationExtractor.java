package com.phishbust.url.lexical.extractor;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.LexicalSignalExtractor;
import com.phishbust.url.lexical.ParsedUrl;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Inspects URL path, query, and fragment components in a single linear pass for suspicious
 * percent-encoding patterns without unbounded decoding or complex regular expressions.
 */
@Component
public class UrlEncodingObfuscationExtractor implements LexicalSignalExtractor {

    public static final String EXCESSIVE_PERCENT_ENCODING = "EXCESSIVE_PERCENT_ENCODING";
    public static final String ENCODED_CONTROL_CHARACTERS = "ENCODED_CONTROL_CHARACTERS";
    public static final String POSSIBLE_DOUBLE_ENCODING = "POSSIBLE_DOUBLE_ENCODING";

    private final LexicalAnalysisProperties properties;

    public UrlEncodingObfuscationExtractor(LexicalAnalysisProperties properties) {
        this.properties = properties;
    }

    @Override
    public int order() {
        return 50;
    }

    @Override
    public List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt) {
        String inspected = parsedUrl.rawPath() + parsedUrl.rawQuery() + parsedUrl.rawFragment();
        if (inspected.isEmpty()) {
            return List.of();
        }

        int percentTokens = 0;
        boolean hasEncodedControlChar = false;
        boolean hasPossibleDoubleEncoding = false;

        int len = inspected.length();
        for (int i = 0; i < len - 2; i++) {
            if (inspected.charAt(i) != '%') {
                continue;
            }
            int hi = hexDigit(inspected.charAt(i + 1));
            int lo = hexDigit(inspected.charAt(i + 2));
            if (hi < 0 || lo < 0) {
                continue;
            }

            percentTokens++;
            int decodedByte = (hi << 4) | lo;

            if (decodedByte <= 0x1F || decodedByte == 0x7F) {
                hasEncodedControlChar = true;
            }

            // Detect %25XX (encoded '%' followed by two hex digits)
            if (decodedByte == 0x25 && i + 4 < len
                    && hexDigit(inspected.charAt(i + 3)) >= 0
                    && hexDigit(inspected.charAt(i + 4)) >= 0) {
                hasPossibleDoubleEncoding = true;
            }

            i += 2;
        }

        List<SecuritySignal> signals = new ArrayList<>();

        if (hasEncodedControlChar) {
            signals.add(new SecuritySignal(
                    ENCODED_CONTROL_CHARACTERS,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.HIGH,
                    "URL contains percent-encoded ASCII control characters, which may indicate obfuscation or injection attempts.",
                    detectedAt
            ));
        }

        if (hasPossibleDoubleEncoding) {
            signals.add(new SecuritySignal(
                    POSSIBLE_DOUBLE_ENCODING,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.MEDIUM,
                    "URL contains nested percent-encoding patterns (%25XX), which may indicate deliberate obfuscation.",
                    detectedAt
            ));
        }

        double encodedRatio = (percentTokens * 3.0) / inspected.length();
        if (percentTokens > properties.maxPercentEncodedTokens()
                && encodedRatio >= properties.maxPercentEncodedRatio()) {
            signals.add(new SecuritySignal(
                    EXCESSIVE_PERCENT_ENCODING,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.MEDIUM,
                    "URL contains " + percentTokens + " percent-encoded sequences, exceeding the configured obfuscation thresholds.",
                    detectedAt
            ));
        }

        return signals;
    }

    private static int hexDigit(char ch) {
        if (ch >= '0' && ch <= '9') {
            return ch - '0';
        }
        if (ch >= 'a' && ch <= 'f') {
            return ch - 'a' + 10;
        }
        if (ch >= 'A' && ch <= 'F') {
            return ch - 'A' + 10;
        }
        return -1;
    }
}
