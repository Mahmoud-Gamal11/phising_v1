# PhishBust Phase 7 — Asynchronous Analysis & Background Processing

## Overview

Phase 7 decouples `POST /api/v1/urls/analyze` from slow external HTTP operations (VirusTotal submission and future AI inference) using a bounded, Spring-managed `ThreadPoolTaskExecutor` (`urlAnalysisTaskExecutor`).

HTTP request threads perform only fast local validation, normalization, SHA-256 hashing, local lexical extraction, cache/cooldown lookup, and `PENDING` registration before immediately returning `202 Accepted`.

## Background Execution Architecture

```text
POST /api/v1/urls/analyze (Tomcat HTTP thread)
  ├── UrlValidator → UrlNormalizer → UrlHasher → LexicalAnalysisEngine (fast, local)
  ├── Check COMPLETED cache → 200 OK (CACHE_HIT)
  ├── Check FAILED cooldown → 200 OK (FAILED_COOLDOWN)
  └── UrlThreatIntelligenceOrchestrator.registerOrReusePending(...) [per-urlHash lock]
        ├── Reused active PENDING/ANALYZING → 202 Accepted (PENDING_REUSE, no new task)
        └── Persisted new PENDING row → UrlAnalysisBackgroundWorker.dispatch(recordId, normalizedUrl, urlHash)
              ├── Accepted → 202 Accepted (NEW_ANALYSIS) immediately
              └── Queue saturated (AbortPolicy) → persists FAILED + COULD_NOT_VERIFY cleanly

phishbust-analysis-* worker thread
  └── UrlAnalysisBackgroundWorker.execute(task)
        ├── Reloads entity by UUID (no JPA entity crosses threads)
        ├── Validates PENDING → ANALYZING via AnalysisStateMachine
        ├── Submits to ThreatIntelligenceProvider outside any open DB transaction
        ├── Reloads fresh @Version entity and saves virusTotalAnalysisId
        └── On provider/unexpected failure → persists FAILED + COULD_NOT_VERIFY + versioned verdict
```

## Lifecycle & State Transitions (`AnalysisStateMachine`)

| Current State | Allowed Next States | Meaning |
|---|---|---|
| `PENDING` | `PENDING`, `ANALYZING`, `COMPLETED`, `FAILED` | Accepted and queued for background processing. |
| `ANALYZING` | `ANALYZING`, `COMPLETED`, `FAILED` | Background worker started and/or VirusTotal analysis is in progress. |
| `COMPLETED` | `COMPLETED` (terminal) | Analysis finished and versioned verdict persisted. |
| `FAILED` | `FAILED` (terminal) | Unrecoverable provider, saturation, or processing failure (`COULD_NOT_VERIFY`). |

## Executor Configuration (`phishbust.url-analysis.async`)

| Property | Env Variable | Default |
|---|---|---|
| `core-pool-size` | `PHISHBUST_ASYNC_CORE_POOL_SIZE` | `4` |
| `max-pool-size` | `PHISHBUST_ASYNC_MAX_POOL_SIZE` | `8` |
| `queue-capacity` | `PHISHBUST_ASYNC_QUEUE_CAPACITY` | `100` |
| `thread-name-prefix` | `PHISHBUST_ASYNC_THREAD_PREFIX` | `phishbust-analysis-` |
| `await-termination-seconds` | `PHISHBUST_ASYNC_AWAIT_TERMINATION_SECONDS` | `30` |

- Graceful shutdown enabled (`waitForTasksToCompleteOnShutdown = true`).
- Rejection policy: `ThreadPoolExecutor.AbortPolicy` (fails fast instead of blocking Tomcat threads with `CallerRunsPolicy`); `UrlAnalysisBackgroundWorker.dispatch` catches `TaskRejectedException`/`RejectedExecutionException` and persists `FAILED` + `COULD_NOT_VERIFY`.

## Transaction & Thread-Safety Decisions

- **No open transactions across external HTTP calls**: DB writes (`PENDING`, `ANALYZING`, `virusTotalAnalysisId`, `COMPLETED`, `FAILED`) execute in short repository transactions.
- **No JPA entities passed across threads**: Only immutable `UrlAnalysisBackgroundTask(UUID recordId, String normalizedUrl, String urlHash)` is handed to the executor.
- **Optimistic locking (`@Version`)**: Flyway `V3__add_optimistic_lock_version.sql` adds `version INTEGER DEFAULT 0 NOT NULL` on Oracle to prevent lost updates between background workers and concurrent `GET` status polls.

## Single-Instance vs. Multi-Instance Guarantees

- **Single JVM instance (Modular Monolith)**: 64-stripe `ReentrantLock` keyed by `urlHash` guarantees at most one active `PENDING`/`ANALYZING` record, one background task dispatch, and one VirusTotal submission per normalized URL.
- **Multi-instance deployment limitation**: In-memory locks and `ThreadPoolTaskExecutor` queues are **per JVM instance** and not durable across hard crashes or horizontal scaling. Multi-instance deployments will require:
  1. An Oracle function-based unique index (`CASE WHEN analysis_status IN ('PENDING','ANALYZING') THEN url_hash END`) to enforce cross-instance active uniqueness at the database level.
  2. A durable job queue (e.g., DB-backed outbox/worker table or external broker) if tasks must survive abrupt process termination.
