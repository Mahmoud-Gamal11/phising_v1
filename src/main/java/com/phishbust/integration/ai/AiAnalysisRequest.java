package com.phishbust.integration.ai;

import com.phishbust.url.domain.model.SecuritySignal;
import java.util.List;
import java.util.Objects;

/**
 * Contract-independent internal request passed to an {@link AiAnalysisProvider}.
 * Contains only validated/normalized URL data, its SHA-256 hash, and extracted lexical signals —
 * never credentials, cookies, or third-party API keys.
 */
public record AiAnalysisRequest(
        String normalizedUrl,
        String urlHash,
        List<SecuritySignal> lexicalSignals
) {

    public AiAnalysisRequest {
        Objects.requireNonNull(normalizedUrl, "normalizedUrl must not be null");
        Objects.requireNonNull(urlHash, "urlHash must not be null");
        lexicalSignals = lexicalSignals == null ? List.of() : List.copyOf(lexicalSignals);
    }
}
