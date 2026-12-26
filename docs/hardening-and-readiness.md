# PhishBust Hardening & Phase 5 Readiness Guide

## 1. API Rate Limiting

API rate limiting is enforced on `/api/**` by `ApiRateLimitFilter` inside both `DevSecurityConfig` and `ProdSecurityConfig` (registered strictly once via `RateLimitFilterRegistrationConfig`), while excluding `/actuator/**`, Swagger UI docs, and CORS `OPTIONS` preflight requests.

### Algorithm, Concurrency & Bounded Capacity
- Uses a per-client `InMemoryTokenBucketRateLimiter` behind the replaceable `RateLimiter` interface.
- **Fast path**: Existing client buckets use a lock-free `ConcurrentHashMap.get` lookup plus per-bucket synchronization (no global lock on normal traffic).
- **Strict capacity bound (`max-buckets`, default `10000`)**: New bucket creation is serialized by `creationLock`. When `buckets.size() >= maxBuckets`, stale buckets idle for more than 10 minutes are evicted first. If all `maxBuckets` slots remain occupied by active clients, new client keys **fail closed** with HTTP `429 Too Many Requests` (`Retry-After`) so memory stays strictly bounded and rotating IPs cannot bypass rate limiting.
- **Deployment limitation**: State is held in-memory **per JVM instance**, resets on application restart, and is not shared across multiple instances. Multi-instance deployments can replace `RateLimiter` with a distributed implementation without changing the filter or security configuration.

### Client Identity & Proxy Trust Model
- `ClientIpResolver` uses `HttpServletRequest.getRemoteAddr()` by default and **ignores `X-Forwarded-For`** to prevent header spoofing.
- `X-Forwarded-For` (leftmost IP) is used **only** when `phishbust.rate-limit.trust-forwarded-headers=true`, `remoteAddr` matches an entry in `phishbust.rate-limit.trusted-proxies`, AND the forwarded value passes strict IPv4/IPv6 literal validation (malformed values fall back safely to `remoteAddr`).

### Configuration (`phishbust.rate-limit`)
| Property | Env Variable | Default |
|---|---|---|
| `enabled` | `PHISHBUST_RATE_LIMIT_ENABLED` | `true` |
| `requests-per-minute` | `PHISHBUST_RATE_LIMIT_REQUESTS_PER_MINUTE` | `60` |
| `burst-capacity` | `PHISHBUST_RATE_LIMIT_BURST_CAPACITY` | `20` |
| `max-buckets` | `PHISHBUST_RATE_LIMIT_MAX_BUCKETS` | `10000` |
| `trust-forwarded-headers` | `PHISHBUST_RATE_LIMIT_TRUST_FORWARDED_HEADERS` | `false` |
| `trusted-proxies` | `PHISHBUST_RATE_LIMIT_TRUSTED_PROXIES` | *(empty)* |

When exceeded, the API returns HTTP `429 Too Many Requests` with `Retry-After` and `X-RateLimit-Remaining: 0` headers and a standard `ApiErrorResponse` (`code: "RATE_LIMIT_EXCEEDED"`).

---

## 2. Public Suffix List (PSL) Strategy

`ExcessiveSubdomainsExtractor` delegates suffix counting to the replaceable `PublicSuffixResolver` interface (`ConfigurablePublicSuffixResolver`).

- **Current implementation**: Strictly offline, zero external dependencies, matches arbitrary-depth configured multi-part public suffixes (`co.uk`, `com.au`, `k12.ma.us`, etc.) and falls back conservatively to 1-label TLD for unknown suffixes.
- **Coverage status**: Full Mozilla Public Suffix List coverage is **deferred** (not claimed).
- **Recommended update strategy**: Package the official Mozilla `public_suffix_list.dat` as a classpath resource refreshed via CI builds and provide a `MozillaPslPublicSuffixResolver` bean implementing `PublicSuffixResolver` with zero runtime network calls.

---

## 3. Verdict Persistence & Policy Versioning Readiness (Phase 5 Design)

`VerdictPolicy` exposes `policyVersion()` (currently `"v1-conservative"` in `DefaultVerdictPolicy`), and `VerdictEvaluation` records `policyVersion`.

- **Current behavior**: No Flyway migration was added prematurely; `UrlAnalysisServiceImpl.ensureVerdictEvaluated` evaluates verdicts when `decisionStatus == null`, keeping conservative Phase 3 semantics unchanged (`DANGEROUS` if `maliciousCount > 0`, otherwise `COULD_NOT_VERIFY`, never `SAFE`).
- **Recommended Phase 5 Oracle Flyway `V2` migration**:
  - Add `verdict_policy_version VARCHAR2(32)` and `verdict_evaluated_at TIMESTAMP(6) WITH TIME ZONE` to `url_analysis_records`.
  - Recalculation rule: on `CACHE_HIT` or `getAnalysisById`, re-evaluate and persist if `decisionStatus == null` **or** `!verdictPolicy.policyVersion().equals(record.getVerdictPolicyVersion())`, without modifying VirusTotal detection counts, `analyzedAt`, or `cacheExpiresAt`.
