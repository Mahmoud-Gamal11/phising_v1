package com.phishbust.security.ratelimit;

import com.phishbust.config.RateLimitProperties;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * Resolves the rate-limiting client IP address using a strict trusted-proxy model.
 *
 * <p>{@code X-Forwarded-For} is ignored by default to prevent header spoofing. It is only
 * consulted when {@code phishbust.rate-limit.trust-forwarded-headers=true} AND the servlet
 * container's {@code remoteAddr} is explicitly listed in {@code phishbust.rate-limit.trusted-proxies}.
 * Malformed forwarded IP values are rejected and fall back safely to {@code remoteAddr}.
 */
@Component
public class ClientIpResolver {

    private static final String X_FORWARDED_FOR = "X-Forwarded-For";
    private static final int MAX_IP_LENGTH = 45; // Max IPv6 / IPv4-mapped IPv6 literal length

    private final boolean trustForwardedHeaders;
    private final Set<String> trustedProxies;

    public ClientIpResolver(RateLimitProperties properties) {
        this.trustForwardedHeaders = properties.trustForwardedHeaders();
        this.trustedProxies = properties.trustedProxies().stream()
                .filter(ip -> ip != null && !ip.isBlank())
                .map(String::trim)
                .collect(Collectors.toUnmodifiableSet());
    }

    public String resolveClientIp(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        if (remoteAddr == null || remoteAddr.isBlank()) {
            return "unknown";
        }
        String trimmedRemote = remoteAddr.trim();

        if (!trustForwardedHeaders || !trustedProxies.contains(trimmedRemote)) {
            return trimmedRemote;
        }

        String forwarded = request.getHeader(X_FORWARDED_FOR);
        if (forwarded == null || forwarded.isBlank()) {
            return trimmedRemote;
        }

        int commaIndex = forwarded.indexOf(',');
        String firstHop = (commaIndex >= 0 ? forwarded.substring(0, commaIndex) : forwarded).trim();
        return isValidIpLiteral(firstHop) ? firstHop : trimmedRemote;
    }

    private static boolean isValidIpLiteral(String candidate) {
        if (candidate == null || candidate.isEmpty() || candidate.length() > MAX_IP_LENGTH) {
            return false;
        }
        if (candidate.indexOf(':') >= 0) {
            return isPlausibleIpv6(candidate);
        }
        return isValidIpv4(candidate);
    }

    private static boolean isValidIpv4(String ip) {
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            int value = 0;
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
                value = value * 10 + (c - '0');
            }
            if (value > 255) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPlausibleIpv6(String ip) {
        int colons = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == ':') {
                colons++;
            } else if (!((c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F')
                    || c == '.')) {
                return false;
            }
        }
        return colons >= 2 && colons <= 7;
    }
}
