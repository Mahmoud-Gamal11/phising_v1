package com.phishbust.url.lexical;

import com.phishbust.url.domain.model.SecuritySignal;
import java.time.Instant;
import java.util.List;

/**
 * Extension point for stateless lexical security signal extractors.
 *
 * <p>Implementations must not perform external HTTP requests, DNS lookups, or socket operations,
 * and must never embed raw query parameter values or credentials in emitted descriptions.
 */
public interface LexicalSignalExtractor {

    /**
     * Extracts zero or more explainable {@link SecuritySignal} instances from the parsed URL.
     *
     * @param parsedUrl pre-parsed URL components
     * @param detectedAt shared detection timestamp for the current engine run
     * @return list of extracted security signals (never null)
     */
    List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt);

    /**
     * Deterministic execution order (lower runs first).
     */
    default int order() {
        return 100;
    }
}
