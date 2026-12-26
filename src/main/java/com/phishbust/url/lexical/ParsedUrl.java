package com.phishbust.url.lexical;

import com.phishbust.common.exception.InvalidRequestException;
import com.phishbust.url.service.UrlValidator;
import java.net.URI;
import java.util.Locale;
import java.util.Optional;

/**
 * Immutable, pre-parsed URL representation shared across lexical signal extractors.
 * Performs strictly local syntax parsing with zero network or DNS operations.
 */
public record ParsedUrl(
        String rawUrl,
        String scheme,
        String rawUserInfo,
        String host,
        boolean ipv6Literal,
        int port,
        String rawPath,
        String rawQuery,
        String rawFragment
) {

    /**
     * Safely parses an HTTP/HTTPS URL into its lexical components without throwing on malformed input.
     */
    public static Optional<ParsedUrl> parse(String url) {
        if (url == null || url.isBlank()) {
            return Optional.empty();
        }
        String trimmed = url.trim();
        int schemeSeparator = trimmed.indexOf("://");
        if (schemeSeparator <= 0) {
            return Optional.empty();
        }

        try {
            URI uri = UrlValidator.parseWithInternationalizedHostSupport(trimmed, schemeSeparator);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return Optional.empty();
            }

            boolean ipv6 = host.startsWith("[") && host.endsWith("]");
            String cleanHost = ipv6
                    ? host.substring(1, host.length() - 1).toLowerCase(Locale.ROOT)
                    : host.toLowerCase(Locale.ROOT);

            return Optional.of(new ParsedUrl(
                    trimmed,
                    uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "",
                    uri.getRawUserInfo(),
                    cleanHost,
                    ipv6,
                    uri.getPort(),
                    uri.getRawPath() != null ? uri.getRawPath() : "",
                    uri.getRawQuery() != null ? uri.getRawQuery() : "",
                    uri.getRawFragment() != null ? uri.getRawFragment() : ""
            ));
        } catch (InvalidRequestException | IllegalArgumentException ex) {
            return Optional.empty();
        }
    }
}
