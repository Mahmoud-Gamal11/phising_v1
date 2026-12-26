package com.phishbust.url.lexical.extractor;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.LexicalSignalExtractor;
import com.phishbust.url.lexical.ParsedUrl;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Detects configurable phishing-associated keywords in URL path and query components
 * using case-insensitive token scanning without exposing raw query values.
 */
@Component
public class SuspiciousKeywordExtractor implements LexicalSignalExtractor {

    public static final String SIGNAL_CODE = "SUSPICIOUS_KEYWORD";

    private final Set<String> keywords;

    public SuspiciousKeywordExtractor(LexicalAnalysisProperties properties) {
        Set<String> normalized = new LinkedHashSet<>();
        for (String kw : properties.suspiciousKeywords()) {
            if (kw != null && !kw.isBlank()) {
                normalized.add(kw.trim().toLowerCase(Locale.ROOT));
            }
        }
        this.keywords = Set.copyOf(normalized);
    }

    @Override
    public int order() {
        return 30;
    }

    @Override
    public List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt) {
        if (keywords.isEmpty()) {
            return List.of();
        }

        Set<String> matched = new LinkedHashSet<>();
        scanTokens(parsedUrl.rawPath(), matched);
        scanTokens(parsedUrl.rawQuery(), matched);

        if (matched.isEmpty()) {
            return List.of();
        }

        SignalSeverity severity = matched.size() >= 2 ? SignalSeverity.MEDIUM : SignalSeverity.LOW;
        String description = "URL path or query contains " + matched.size()
                + " phishing-associated keyword(s) commonly used in authentication, account verification, or payment lures.";

        return List.of(new SecuritySignal(
                SIGNAL_CODE,
                AnalysisSource.LEXICAL_ANALYSIS,
                severity,
                description,
                detectedAt
        ));
    }

    private void scanTokens(String text, Set<String> matched) {
        if (text == null || text.isEmpty()) {
            return;
        }
        int start = -1;
        for (int i = 0; i <= text.length(); i++) {
            boolean isAlnum = i < text.length() && Character.isLetterOrDigit(text.charAt(i));
            if (isAlnum && start == -1) {
                start = i;
            } else if (!isAlnum && start != -1) {
                String token = text.substring(start, i).toLowerCase(Locale.ROOT);
                if (keywords.contains(token)) {
                    matched.add(token);
                }
                start = -1;
            }
        }
    }
}
