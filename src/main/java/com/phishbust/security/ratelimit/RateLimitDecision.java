package com.phishbust.security.ratelimit;

/**
 * Result of a rate-limit consumption check for a single client identity.
 */
public record RateLimitDecision(
        boolean allowed,
        long remainingTokens,
        long retryAfterSeconds
) {

    public static RateLimitDecision allow(long remainingTokens) {
        return new RateLimitDecision(true, Math.max(0L, remainingTokens), 0L);
    }

    public static RateLimitDecision reject(long retryAfterSeconds) {
        return new RateLimitDecision(false, 0L, Math.max(1L, retryAfterSeconds));
    }
}
