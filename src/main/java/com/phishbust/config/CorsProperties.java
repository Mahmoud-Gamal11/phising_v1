package com.phishbust.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties for Cross-Origin Resource Sharing (CORS).
 *
 * <p>Note: CORS restricts browser cross-origin requests and is NOT an authentication or
 * authorization mechanism. Wildcard origins ({@code *}) are rejected at startup when
 * {@code allowCredentials} is {@code true}.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.security.cors")
public record CorsProperties(
        List<String> allowedOrigins,
        List<String> allowedMethods,
        List<String> allowedHeaders,
        List<String> exposedHeaders,
        boolean allowCredentials,
        @NotNull Duration maxAge
) {

    public static final List<String> DEFAULT_EXPOSED_HEADERS = List.of(
            "Location",
            "Retry-After",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining"
    );

    public CorsProperties {
        allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
        allowedMethods = allowedMethods == null ? List.of() : List.copyOf(allowedMethods);
        allowedHeaders = allowedHeaders == null ? List.of() : List.copyOf(allowedHeaders);
        exposedHeaders = (exposedHeaders == null || exposedHeaders.isEmpty())
                ? DEFAULT_EXPOSED_HEADERS
                : List.copyOf(exposedHeaders);
    }

    /**
     * Prevents insecure wildcard origins when credentials (cookies or Authorization headers) are enabled.
     */
    @AssertTrue(message = "CORS allowedOrigins must not contain wildcard '*' when allowCredentials is true.")
    public boolean isOriginCredentialsConfigurationValid() {
        if (!allowCredentials) {
            return true;
        }
        return allowedOrigins.stream()
                .map(String::trim)
                .noneMatch(origin -> "*".equals(origin) || origin.contains("*"));
    }
}
