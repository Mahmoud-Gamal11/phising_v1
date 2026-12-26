package com.phishbust.security.ratelimit;

import com.phishbust.config.RateLimitProperties;
import java.time.Clock;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Thread-safe, strictly bounded per-client token-bucket {@link RateLimiter}.
 *
 * <p>Concurrency and capacity guarantees:
 * <ul>
 *   <li>Existing clients follow a lock-free map lookup and per-bucket synchronization (no global
 *       bottleneck on normal traffic).</li>
 *   <li>New bucket creation is serialized by {@code creationLock} so the map size can NEVER exceed
 *       {@code properties.maxBuckets()} even under concurrent multi-IP bursts.</li>
 *   <li>When capacity is reached, expired/stale buckets (idle &gt; 10 minutes) are evicted first.
 *       If all {@code maxBuckets} slots remain occupied by active clients, new client keys fail
 *       closed with HTTP 429 ({@code RateLimitDecision.reject}) rather than growing memory
 *       unboundedly or allowing unlimited bypass.</li>
 * </ul>
 *
 * <p>Deployment limitation: state is held in-memory per JVM instance, resets on restart, and is
 * not shared across multiple application instances.
 */
@Component
public class InMemoryTokenBucketRateLimiter implements RateLimiter {

    static final long STALE_BUCKET_NANOS = 10L * 60L * 1_000_000_000L; // 10 minutes

    private final RateLimitProperties properties;
    private final Clock clock;
    private final ConcurrentHashMap<String, TokenBucket> buckets = new ConcurrentHashMap<>();
    private final ReentrantLock creationLock = new ReentrantLock();

    @Autowired
    public InMemoryTokenBucketRateLimiter(RateLimitProperties properties) {
        this(properties, Clock.systemUTC());
    }

    InMemoryTokenBucketRateLimiter(RateLimitProperties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
    }

    @Override
    public RateLimitDecision tryConsume(String clientKey) {
        if (!properties.enabled()) {
            return RateLimitDecision.allow(properties.burstCapacity());
        }

        String key = (clientKey == null || clientKey.isBlank()) ? "unknown" : clientKey;
        long nowNanos = clock.millis() * 1_000_000L;
        double refillTokensPerNano = properties.requestsPerMinute() / 60_000_000_000.0;

        // Fast path for existing clients: no global lock
        TokenBucket bucket = buckets.get(key);
        if (bucket != null) {
            return bucket.tryConsume(properties.burstCapacity(), refillTokensPerNano, nowNanos);
        }

        // Slow path for new client bucket creation: enforces strict maxBuckets bound
        bucket = getOrCreateBoundedBucket(key, nowNanos);
        if (bucket == null) {
            long retryAfter = Math.max(1L, (long) Math.ceil(60.0 / properties.requestsPerMinute()));
            return RateLimitDecision.reject(retryAfter);
        }

        return bucket.tryConsume(properties.burstCapacity(), refillTokensPerNano, nowNanos);
    }

    int activeBucketCount() {
        return buckets.size();
    }

    private TokenBucket getOrCreateBoundedBucket(String key, long nowNanos) {
        creationLock.lock();
        try {
            TokenBucket existing = buckets.get(key);
            if (existing != null) {
                return existing;
            }

            if (buckets.size() >= properties.maxBuckets()) {
                evictStaleBuckets(nowNanos);
            }

            if (buckets.size() >= properties.maxBuckets()) {
                // Fail closed: do not exceed maxBuckets and do not allow unlimited bypass
                return null;
            }

            TokenBucket created = new TokenBucket(properties.burstCapacity(), nowNanos);
            buckets.put(key, created);
            return created;
        } finally {
            creationLock.unlock();
        }
    }

    private void evictStaleBuckets(long nowNanos) {
        buckets.entrySet().removeIf(entry ->
                (nowNanos - entry.getValue().lastAccessNanos()) > STALE_BUCKET_NANOS);
    }

    private static final class TokenBucket {
        private double tokens;
        private long lastRefillNanos;
        private volatile long lastAccessNanos;

        private TokenBucket(int initialCapacity, long nowNanos) {
            this.tokens = initialCapacity;
            this.lastRefillNanos = nowNanos;
            this.lastAccessNanos = nowNanos;
        }

        private synchronized RateLimitDecision tryConsume(
                int maxCapacity,
                double refillTokensPerNano,
                long nowNanos
        ) {
            lastAccessNanos = nowNanos;
            long elapsedNanos = Math.max(0L, nowNanos - lastRefillNanos);
            if (elapsedNanos > 0L) {
                double added = elapsedNanos * refillTokensPerNano;
                tokens = Math.min(maxCapacity, tokens + added);
                lastRefillNanos = nowNanos;
            }

            if (tokens >= 1.0) {
                tokens -= 1.0;
                return RateLimitDecision.allow((long) Math.floor(tokens));
            }

            double missingTokens = 1.0 - tokens;
            long nanosToWait = (long) Math.ceil(missingTokens / refillTokensPerNano);
            long retryAfterSeconds = Math.max(1L, (long) Math.ceil(nanosToWait / 1_000_000_000.0));
            return RateLimitDecision.reject(retryAfterSeconds);
        }

        private long lastAccessNanos() {
            return lastAccessNanos;
        }
    }
}
