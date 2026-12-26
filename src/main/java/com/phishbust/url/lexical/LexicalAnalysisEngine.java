package com.phishbust.url.lexical;

import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.model.SecuritySignal;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Central stateless engine coordinating all registered {@link LexicalSignalExtractor} beans.
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Strictly local analysis: zero network calls, zero DNS lookups, zero database writes.</li>
 *   <li>Deterministic ordering and deduplication by signal code.</li>
 *   <li>Never logs raw URLs, query parameters, or credentials.</li>
 *   <li>Handles disabled configuration and malformed input safely without throwing.</li>
 * </ul>
 */
@Component
public class LexicalAnalysisEngine {

    private static final Logger log = LoggerFactory.getLogger(LexicalAnalysisEngine.class);

    private final List<LexicalSignalExtractor> extractors;
    private final LexicalAnalysisProperties properties;

    public LexicalAnalysisEngine(
            List<LexicalSignalExtractor> extractors,
            LexicalAnalysisProperties properties
    ) {
        this.extractors = extractors == null
                ? List.of()
                : extractors.stream()
                        .sorted(Comparator.comparingInt(LexicalSignalExtractor::order)
                                .thenComparing(e -> e.getClass().getSimpleName()))
                        .toList();
        this.properties = properties;
    }

    /**
     * Analyzes the given URL and returns an immutable, deterministically ordered list of
     * deduplicated lexical {@link SecuritySignal} instances.
     *
     * @param url the validated/normalized URL to inspect
     * @return immutable list of extracted lexical signals (empty if disabled or unparseable)
     */
    public List<SecuritySignal> analyze(String url) {
        if (!properties.enabled() || url == null || url.isBlank()) {
            return List.of();
        }

        Optional<ParsedUrl> parsedOptional = ParsedUrl.parse(url);
        if (parsedOptional.isEmpty()) {
            log.debug("Skipping lexical analysis because input URL could not be parsed safely.");
            return List.of();
        }

        ParsedUrl parsedUrl = parsedOptional.get();
        Instant detectedAt = Instant.now();
        Map<String, SecuritySignal> deduplicated = new LinkedHashMap<>();

        for (LexicalSignalExtractor extractor : extractors) {
            try {
                List<SecuritySignal> signals = extractor.extract(parsedUrl, detectedAt);
                if (signals == null) {
                    continue;
                }
                for (SecuritySignal signal : signals) {
                    if (signal != null && signal.code() != null) {
                        deduplicated.putIfAbsent(signal.code(), signal);
                    }
                }
            } catch (RuntimeException ex) {
                log.warn("Lexical extractor {} failed safely: {}",
                        extractor.getClass().getSimpleName(), ex.getClass().getSimpleName());
            }
        }

        return List.copyOf(deduplicated.values());
    }
}
