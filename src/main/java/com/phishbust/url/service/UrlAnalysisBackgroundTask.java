package com.phishbust.url.service;

import java.util.Objects;
import java.util.UUID;

/**
 * Immutable background task payload passed across thread boundaries.
 * Carries only stable identifiers and immutable strings — never managed JPA entities.
 */
public record UrlAnalysisBackgroundTask(
        UUID recordId,
        String normalizedUrl,
        String urlHash
) {

    public UrlAnalysisBackgroundTask {
        Objects.requireNonNull(recordId, "recordId must not be null");
        Objects.requireNonNull(normalizedUrl, "normalizedUrl must not be null");
        Objects.requireNonNull(urlHash, "urlHash must not be null");
    }
}
