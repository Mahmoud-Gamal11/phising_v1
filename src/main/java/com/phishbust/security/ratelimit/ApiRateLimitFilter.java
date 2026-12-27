package com.phishbust.security.ratelimit;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishbust.common.response.ApiErrorResponse;
import com.phishbust.config.RateLimitProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Servlet filter enforcing API rate limiting on {@code /api/**} endpoints while excluding
 * Actuator health/info endpoints, Swagger UI docs, and CORS preflight {@code OPTIONS} requests.
 *
 * <p>Read/polling requests ({@code GET}/{@code HEAD}) use a separate per-IP bucket namespace
 * ({@code READ:<ip>}) from write/submission requests ({@code WRITE:<ip>}) so hitting a URL
 * submission burst limit does not block legitimate polling of already-accepted analyses while
 * still protecting polling endpoints from abuse.
 */
@Component
public class ApiRateLimitFilter extends OncePerRequestFilter {

    private static final String RATE_LIMIT_LIMIT_HEADER = "X-RateLimit-Limit";
    private static final String RATE_LIMIT_REMAINING_HEADER = "X-RateLimit-Remaining";

    private final RateLimitProperties properties;
    private final RateLimiter rateLimiter;
    private final ClientIpResolver clientIpResolver;
    private final ObjectMapper objectMapper;

    public ApiRateLimitFilter(
            RateLimitProperties properties,
            RateLimiter rateLimiter,
            ClientIpResolver clientIpResolver,
            ObjectMapper objectMapper
    ) {
        this.properties = properties;
        this.rateLimiter = rateLimiter;
        this.clientIpResolver = clientIpResolver;
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!properties.enabled()) {
            return true;
        }
        if (HttpMethod.OPTIONS.matches(request.getMethod())) {
            return true;
        }
        String path = request.getRequestURI();
        return path == null || !path.startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String clientIp = clientIpResolver.resolveClientIp(request);
        String bucketKey = resolveBucketNamespace(request.getMethod()) + ":" + clientIp;
        RateLimitDecision decision = rateLimiter.tryConsume(bucketKey);

        response.setHeader(RATE_LIMIT_LIMIT_HEADER, String.valueOf(properties.requestsPerMinute()));

        if (decision.allowed()) {
            response.setHeader(RATE_LIMIT_REMAINING_HEADER, String.valueOf(decision.remainingTokens()));
            filterChain.doFilter(request, response);
            return;
        }

        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(decision.retryAfterSeconds()));
        response.setHeader(RATE_LIMIT_REMAINING_HEADER, "0");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);

        ApiErrorResponse error = ApiErrorResponse.of(
                HttpStatus.TOO_MANY_REQUESTS,
                "RATE_LIMIT_EXCEEDED",
                "Too many requests. Please retry after " + decision.retryAfterSeconds() + " second(s).",
                request.getRequestURI()
        );
        objectMapper.writeValue(response.getOutputStream(), error);
    }

    private String resolveBucketNamespace(String method) {
        if (HttpMethod.GET.matches(method) || HttpMethod.HEAD.matches(method)) {
            return "READ";
        }
        return "WRITE";
    }
}
