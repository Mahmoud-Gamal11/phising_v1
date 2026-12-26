package com.phishbust.security.ratelimit;

/**
 * Replaceable rate-limiter contract.
 * Currently backed by {@link InMemoryTokenBucketRateLimiter} for single-instance Modular Monolith
 * deployments; can be replaced with a distributed store in multi-instance deployments without
 * changing the HTTP filter or security configuration.
 */
public interface RateLimiter {

    /**
     * Attempts to consume one request token for the given client key.
     *
     * @param clientKey resolved client identifier (e.g., client IP address)
     * @return decision indicating whether the request is allowed and retry metadata
     */
    RateLimitDecision tryConsume(String clientKey);
}
