package com.phishbust.url.service;

import com.phishbust.common.exception.InvalidRequestException;
import com.phishbust.config.UrlAnalysisProperties;
import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Performs strict server-side URL syntax and scheme validation without making any network calls
 * (preventing SSRF) and without mutating URL semantics.
 *
 * <p>A syntactically valid URL is never assumed to be safe.
 */
@Component
public class UrlValidator {

    private static final Set<String> SUPPORTED_SCHEMES = Set.of("http", "https");

    private final UrlAnalysisProperties properties;

    public UrlValidator(UrlAnalysisProperties properties) {
        this.properties = properties;
    }

    /**
     * Validates the submitted URL string and returns the trimmed input if valid.
     *
     * @param rawUrl the raw URL submitted by the client
     * @return trimmed valid URL string
     * @throws InvalidRequestException if the URL is null, blank, too long, malformed, or uses an unsupported scheme
     */
    public String validate(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new InvalidRequestException("URL must not be null or blank.");
        }

        String trimmed = rawUrl.trim();
        if (trimmed.length() > properties.maxUrlLength()) {
            throw new InvalidRequestException(
                    "URL exceeds maximum allowed length of " + properties.maxUrlLength() + " characters."
            );
        }

        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (Character.isWhitespace(ch) || Character.isISOControl(ch)) {
                throw new InvalidRequestException("URL must not contain whitespace or control characters.");
            }
        }

        int schemeSeparator = trimmed.indexOf("://");
        if (schemeSeparator <= 0) {
            throw new InvalidRequestException("URL must include a supported scheme (http or https).");
        }

        String scheme = trimmed.substring(0, schemeSeparator).toLowerCase(Locale.ROOT);
        if (!SUPPORTED_SCHEMES.contains(scheme)) {
            throw new InvalidRequestException("Unsupported URL scheme. Only HTTP and HTTPS are allowed.");
        }

        URI uri = parseWithInternationalizedHostSupport(trimmed, schemeSeparator);

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new InvalidRequestException("URL must contain a valid host.");
        }

        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new InvalidRequestException("URL port must be between 1 and 65535.");
        }

        return trimmed;
    }

    /**
     * Parses a URI while converting non-ASCII internationalized hostnames to ASCII Punycode
     * before {@link URI} syntax verification so valid IDNs are accepted and malformed IDNs rejected.
     */
    public static URI parseWithInternationalizedHostSupport(String url, int schemeSeparator) {
        String schemePart = url.substring(0, schemeSeparator + 3);
        String remainder = url.substring(schemeSeparator + 3);

        int authorityEnd = findAuthorityEnd(remainder);
        String authority = remainder.substring(0, authorityEnd);
        String suffix = remainder.substring(authorityEnd);

        if (authority.isBlank()) {
            throw new InvalidRequestException("URL must contain a valid host.");
        }

        String userInfoPart = "";
        String hostPort = authority;
        int atIndex = authority.lastIndexOf('@');
        if (atIndex >= 0) {
            userInfoPart = authority.substring(0, atIndex + 1);
            hostPort = authority.substring(atIndex + 1);
        }

        String asciiHostPort = convertHostToAscii(hostPort);
        String candidate = schemePart + userInfoPart + asciiHostPort + suffix;

        try {
            URI uri = new URI(candidate);
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new InvalidRequestException("URL must contain a valid host.");
            }
            return uri;
        } catch (URISyntaxException ex) {
            throw new InvalidRequestException("URL has invalid URI syntax.");
        }
    }

    private static String convertHostToAscii(String hostPort) {
        if (hostPort.isBlank()) {
            throw new InvalidRequestException("URL must contain a valid host.");
        }
        // IPv6 literal in brackets: [::1] or [::1]:8080
        if (hostPort.startsWith("[")) {
            return hostPort;
        }

        String host = hostPort;
        String portPart = "";
        int colonIndex = hostPort.lastIndexOf(':');
        if (colonIndex >= 0) {
            host = hostPort.substring(0, colonIndex);
            portPart = hostPort.substring(colonIndex);
            String portDigits = portPart.substring(1);
            if (portDigits.isEmpty() || !portDigits.chars().allMatch(Character::isDigit)) {
                throw new InvalidRequestException("URL contains an invalid port.");
            }
        }

        if (host.isBlank()) {
            throw new InvalidRequestException("URL must contain a valid host.");
        }

        try {
            String asciiHost = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES);
            if (asciiHost.isBlank()) {
                throw new InvalidRequestException("URL host could not be encoded as a valid domain name.");
            }
            return asciiHost + portPart;
        } catch (IllegalArgumentException ex) {
            throw new InvalidRequestException("URL contains an invalid hostname.");
        }
    }

    private static int findAuthorityEnd(String remainder) {
        int end = remainder.length();
        for (int i = 0; i < remainder.length(); i++) {
            char c = remainder.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                end = i;
                break;
            }
        }
        return end;
    }
}
