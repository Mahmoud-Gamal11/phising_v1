package com.phishbust.url.service;

import java.net.URI;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Deterministically normalizes a validated HTTP/HTTPS URL while preserving security-relevant
 * components.
 *
 * <p>Normalization rules:
 * <ul>
 *   <li>Trims outer whitespace.</li>
 *   <li>Lowercases scheme ({@code http} / {@code https}).</li>
 *   <li>Converts internationalized hostnames to lowercase ASCII Punycode via IDNA.</li>
 *   <li>Removes default ports only ({@code :80} for {@code http}, {@code :443} for {@code https});
 *       preserves all non-default ports.</li>
 *   <li>Preserves path casing, trailing slashes, query parameters, and fragments verbatim so
 *       security-relevant URL semantics are never silently discarded.</li>
 * </ul>
 */
@Component
public class UrlNormalizer {

    /**
     * Normalizes a previously validated URL into its deterministic canonical form.
     *
     * @param validatedUrl a valid HTTP or HTTPS URL
     * @return normalized URL string
     */
    public String normalize(String validatedUrl) {
        String trimmed = validatedUrl.trim();
        int schemeSeparator = trimmed.indexOf("://");
        URI uri = UrlValidator.parseWithInternationalizedHostSupport(trimmed, schemeSeparator);

        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();

        boolean isDefaultPort = (port == 80 && "http".equals(scheme))
                || (port == 443 && "https".equals(scheme));

        StringBuilder normalized = new StringBuilder(trimmed.length());
        normalized.append(scheme).append("://");

        if (uri.getRawUserInfo() != null) {
            normalized.append(uri.getRawUserInfo()).append('@');
        }

        normalized.append(host);

        if (port != -1 && !isDefaultPort) {
            normalized.append(':').append(port);
        }

        if (uri.getRawPath() != null) {
            normalized.append(uri.getRawPath());
        }

        if (uri.getRawQuery() != null) {
            normalized.append('?').append(uri.getRawQuery());
        }

        if (uri.getRawFragment() != null) {
            normalized.append('#').append(uri.getRawFragment());
        }

        return normalized.toString();
    }
}
