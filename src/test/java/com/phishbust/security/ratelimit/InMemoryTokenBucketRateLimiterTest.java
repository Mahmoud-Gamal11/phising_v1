package com.phishbust.security.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.config.RateLimitProperties;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class InMemoryTokenBucketRateLimiterTest {

    @Test
    void enforcesBurstCapacityRefillsOverTimeAndSeparatesClients() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-26T10:00:00Z"));
        Clock mutableClock = mutableClock(now);

        RateLimitProperties props = new RateLimitProperties(true, 60, 2, 100, false, List.of());
        InMemoryTokenBucketRateLimiter limiter = new InMemoryTokenBucketRateLimiter(props, mutableClock);

        assertThat(limiter.tryConsume("10.0.0.1").allowed()).isTrue();
        assertThat(limiter.tryConsume("10.0.0.1").allowed()).isTrue();

        RateLimitDecision rejected = limiter.tryConsume("10.0.0.1");
        assertThat(rejected.allowed()).isFalse();
        assertThat(rejected.remainingTokens()).isZero();
        assertThat(rejected.retryAfterSeconds()).isGreaterThanOrEqualTo(1L);

        // Separate client is unaffected
        assertThat(limiter.tryConsume("10.0.0.2").allowed()).isTrue();

        // Advance clock by 2 seconds (at 60 rpm = 1 token/sec -> 2 tokens refilled)
        now.set(now.get().plusSeconds(2));
        assertThat(limiter.tryConsume("10.0.0.1").allowed()).isTrue();
    }

    @Test
    void neverExceedsMaxBucketsAndFailsClosedWithoutBypassWhenCapacityExhausted() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-26T10:00:00Z"));
        Clock mutableClock = mutableClock(now);

        RateLimitProperties props = new RateLimitProperties(true, 60, 2, 3, false, List.of());
        InMemoryTokenBucketRateLimiter limiter = new InMemoryTokenBucketRateLimiter(props, mutableClock);

        assertThat(limiter.tryConsume("10.0.0.1").allowed()).isTrue();
        assertThat(limiter.tryConsume("10.0.0.2").allowed()).isTrue();
        assertThat(limiter.tryConsume("10.0.0.3").allowed()).isTrue();
        assertThat(limiter.activeBucketCount()).isEqualTo(3);

        // New active clients beyond maxBuckets=3 must fail closed (no bypass, map stays at 3)
        for (int i = 4; i <= 15; i++) {
            RateLimitDecision decision = limiter.tryConsume("10.0.0." + i);
            assertThat(decision.allowed()).isFalse();
            assertThat(decision.retryAfterSeconds()).isGreaterThanOrEqualTo(1L);
            assertThat(limiter.activeBucketCount()).isEqualTo(3);
        }

        // Existing active client still works via fast path
        assertThat(limiter.tryConsume("10.0.0.1").allowed()).isTrue();

        // After stale expiry (> 10 minutes), expired buckets are evicted and new client is admitted
        now.set(now.get().plusSeconds(601));
        assertThat(limiter.tryConsume("10.0.0.99").allowed()).isTrue();
        assertThat(limiter.activeBucketCount()).isEqualTo(1);
    }

    @Test
    void enforcesMaxBucketsUnderConcurrentMultiIpCreation() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 60, 2, 5, false, List.of());
        InMemoryTokenBucketRateLimiter limiter = new InMemoryTokenBucketRateLimiter(props);

        int distinctClients = 20;
        CountDownLatch ready = new CountDownLatch(distinctClients);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(distinctClients);
        AtomicInteger allowed = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();

        ExecutorService executor = Executors.newFixedThreadPool(distinctClients);
        try {
            for (int i = 0; i < distinctClients; i++) {
                String clientIp = "198.51.100." + (i + 1);
                executor.submit(() -> {
                    ready.countDown();
                    try {
                        start.await();
                        if (limiter.tryConsume(clientIp).allowed()) {
                            allowed.incrementAndGet();
                        } else {
                            rejected.incrementAndGet();
                        }
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            ready.await();
            start.countDown();
            done.await();
        } finally {
            executor.shutdownNow();
        }

        assertThat(limiter.activeBucketCount()).isEqualTo(5);
        assertThat(allowed.get()).isEqualTo(5);
        assertThat(rejected.get()).isEqualTo(15);
    }

    @Test
    void allowsAllRequestsWhenDisabled() {
        RateLimitProperties disabled = new RateLimitProperties(false, 1, 1, 1, false, List.of());
        InMemoryTokenBucketRateLimiter limiter = new InMemoryTokenBucketRateLimiter(disabled);

        for (int i = 0; i < 10; i++) {
            assertThat(limiter.tryConsume("10.0.0." + i).allowed()).isTrue();
        }
        assertThat(limiter.activeBucketCount()).isZero();
    }

    @Test
    void enforcesExactBurstLimitUnderConcurrentRequestsFromSingleClient() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 1, 5, 100, false, List.of());
        InMemoryTokenBucketRateLimiter limiter = new InMemoryTokenBucketRateLimiter(props);

        int threads = 12;
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicInteger allowed = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();

        ExecutorService executor = Executors.newFixedThreadPool(threads);
        try {
            for (int i = 0; i < threads; i++) {
                executor.submit(() -> {
                    ready.countDown();
                    try {
                        start.await();
                        if (limiter.tryConsume("192.168.10.5").allowed()) {
                            allowed.incrementAndGet();
                        } else {
                            rejected.incrementAndGet();
                        }
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            ready.await();
            start.countDown();
            done.await();
        } finally {
            executor.shutdownNow();
        }

        assertThat(allowed.get()).isEqualTo(5);
        assertThat(rejected.get()).isEqualTo(7);
    }

    private static Clock mutableClock(AtomicReference<Instant> now) {
        return new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };
    }
}
