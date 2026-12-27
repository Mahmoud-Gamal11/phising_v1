# PhishBust Backend — API Integration Guide

This guide documents the **actually implemented** REST API contract of the PhishBust Java Backend (`Spring Boot 3.4.5`, Java 21, Oracle AI Database 26ai Free) for integration with the **React frontend**, **.NET backend components**, and **Chrome Extension**.

> **Important**: Only implemented endpoints, DTOs, headers, and behaviors are documented here. Do not assume undocumented endpoints or authentication mechanisms exist.

---

## 1. API Base URL Configuration

| Environment | Default Base URL | Configurable Via |
|---|---|---|
| Local Development (`SPRING_PROFILES_ACTIVE=dev`) | `http://localhost:8080` | `SERVER_PORT` |
| Deployed / Production | Provided by deployment environment (HTTPS behind reverse proxy) | `SERVER_PORT` + ingress/reverse proxy |

All versioned API routes are prefixed with `/api/v1`.

Interactive documentation (enabled **only** in `dev` profile):
- OpenAPI 3 JSON: `GET /v3/api-docs`
- Swagger UI: `GET /swagger-ui.html`

Operational endpoints:
- Health check: `GET /actuator/health` (public; detailed components shown when authorized, or always in `dev`)
- Info: `GET /actuator/info` (open in `dev`; authenticated in non-`dev` profiles)

---

## 2. Available Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/v1/urls/analyze` | Submit a URL for phishing analysis (returns cached/cooldown result immediately with `200`, or dispatches async analysis and returns `202` with polling `Location`) |
| `GET` | `/api/v1/urls/analyses/{analysisId}` | Poll status and retrieve the final verdict, detection stats, lexical signals, and evidence summaries |

No collection/list endpoints currently exist; pagination is intentionally not introduced until a list resource is required.

---

## 3. Request Examples

### Submit URL for Analysis

`POST /api/v1/urls/analyze`

```http
POST /api/v1/urls/analyze HTTP/1.1
Host: localhost:8080
Content-Type: application/json
Accept: application/json

{
  "url": "https://example.com/login?ref=1"
}
```

#### Validation Rules (`UrlAnalysisRequest` + `UrlValidator`)
- `url` is required and must not be null or blank (`@NotBlank`).
- Maximum length is `2048` characters (`@Size(max = 2048)` and configurable `phishbust.url-analysis.max-url-length`).
- Must use `http://` or `https://` scheme (`javascript:`, `file:`, `data:`, etc. are rejected with `400 INVALID_REQUEST`).
- Must not contain whitespace or ISO control characters.
- Must contain a valid hostname (IDN domains are Punycode-validated via `IDN.toASCII(..., USE_STD3_ASCII_RULES)`; IPv6 literals in brackets are supported) and valid port (`1–65535`).
- The backend **never fetches or resolves** the submitted URL directly (SSRF prevention).

### Retrieve Analysis Status / Result

`GET /api/v1/urls/analyses/{analysisId}`

```http
GET /api/v1/urls/analyses/7b76e1f2-1f42-4c72-9d7d-7d5b2d223344 HTTP/1.1
Host: localhost:8080
Accept: application/json
```

`analysisId` must be a valid UUID; malformed UUIDs return `400 INVALID_PARAMETER_TYPE`.

---

## 4. Response Examples

All successful (`200` and `202`) responses use the `ApiResponse<UrlAnalysisResponse>` envelope. Null fields are omitted via `@JsonInclude(Include.NON_NULL)`.

### A. HTTP `202 Accepted` — New or Reused Asynchronous Analysis (`PENDING` / `ANALYZING`)

Response headers include:
- `Location: http://localhost:8080/api/v1/urls/analyses/7b76e1f2-1f42-4c72-9d7d-7d5b2d223344`
- `X-RateLimit-Limit: 60`
- `X-RateLimit-Remaining: 19`

```json
{
  "success": true,
  "data": {
    "analysisId": "7b76e1f2-1f42-4c72-9d7d-7d5b2d223344",
    "originalUrl": "https://example.com/login?ref=1",
    "normalizedUrl": "https://example.com/login?ref=1",
    "analysisStatus": "PENDING",
    "decisionStatus": "COULD_NOT_VERIFY",
    "riskLevel": "UNKNOWN",
    "detectionStats": {
      "maliciousCount": 0,
      "suspiciousCount": 0,
      "harmlessCount": 0,
      "undetectedCount": 0,
      "timeoutCount": 0,
      "totalEngines": 0
    },
    "analysisSource": "VIRUSTOTAL",
    "resolution": "NEW_ANALYSIS",
    "signals": [
      {
        "code": "SUSPICIOUS_KEYWORD",
        "source": "LEXICAL_ANALYSIS",
        "severity": "LOW",
        "description": "URL path or query contains authentication-related keyword.",
        "detectedAt": "2026-12-26T20:10:00.120Z"
      }
    ],
    "createdAt": "2026-12-26T20:10:00.125Z",
    "retryAfterSeconds": 5,
    "verdictSummary": "URL could not be verified because threat intelligence analysis is still pending.",
    "verdictReasons": [
      "Threat intelligence analysis is still in progress."
    ],
    "evidence": [
      {
        "source": "VIRUSTOTAL",
        "evidenceType": "THREAT_INTELLIGENCE_SCAN",
        "availability": "PENDING",
        "assessment": "INCONCLUSIVE",
        "severity": "INFO",
        "explanation": "VirusTotal analysis is still pending or in progress."
      }
    ],
    "verdictPolicyVersion": "v2-multi-signal",
    "verdictEvaluatedAt": "2026-12-26T20:10:00.126Z"
  },
  "message": "URL analysis is in progress.",
  "timestamp": "2026-12-26T20:10:00.127Z"
}
```

### B. HTTP `200 OK` — Completed Analysis (`COMPLETED`, or Cached `CACHE_HIT`)

```json
{
  "success": true,
  "data": {
    "analysisId": "7b76e1f2-1f42-4c72-9d7d-7d5b2d223344",
    "originalUrl": "https://example.com/login?ref=1",
    "normalizedUrl": "https://example.com/login?ref=1",
    "analysisStatus": "COMPLETED",
    "decisionStatus": "DANGEROUS",
    "riskLevel": "HIGH",
    "detectionStats": {
      "maliciousCount": 4,
      "suspiciousCount": 1,
      "harmlessCount": 60,
      "undetectedCount": 8,
      "timeoutCount": 0,
      "totalEngines": 73
    },
    "analysisSource": "VIRUSTOTAL",
    "resolution": "RETRIEVED",
    "signals": [
      {
        "code": "SUSPICIOUS_KEYWORD",
        "source": "LEXICAL_ANALYSIS",
        "severity": "LOW",
        "description": "URL path or query contains authentication-related keyword.",
        "detectedAt": "2026-12-26T20:10:06.100Z"
      }
    ],
    "createdAt": "2026-12-26T20:10:00.125Z",
    "analyzedAt": "2026-12-26T20:10:05.900Z",
    "cacheExpiresAt": "2026-12-27T20:10:05.900Z",
    "verdictSummary": "URL classified as DANGEROUS based on malicious detections from VirusTotal.",
    "verdictReasons": [
      "VirusTotal reported 4 malicious detection(s)."
    ],
    "evidence": [
      {
        "source": "VIRUSTOTAL",
        "evidenceType": "THREAT_INTELLIGENCE_SCAN",
        "availability": "AVAILABLE",
        "assessment": "MALICIOUS",
        "severity": "HIGH",
        "observedAt": "2026-12-26T20:10:05.900Z",
        "explanation": "VirusTotal reported 4 malicious and 1 suspicious detection(s) across 73 engine(s)."
      }
    ],
    "verdictPolicyVersion": "v2-multi-signal",
    "verdictEvaluatedAt": "2026-12-26T20:10:06.105Z"
  },
  "timestamp": "2026-12-26T20:10:06.110Z"
}
```

### C. HTTP `200 OK` — Failed Analysis or Active Failure Cooldown (`FAILED` / `COULD_NOT_VERIFY`)

When VirusTotal fails (or the local background queue is saturated), the analysis transitions to `FAILED` with `decisionStatus: "COULD_NOT_VERIFY"` and `riskLevel: "UNKNOWN"` (never `SAFE`). Subsequent submissions for the same URL during the cooldown window return `resolution: "FAILED_COOLDOWN"` and `retryAfterSeconds`.

---

## 5. Error Response Examples

All `4xx` and `5xx` errors (from controllers, validation, Spring Security, and the rate-limit filter) return the standardized `ApiErrorResponse` JSON envelope. Empty `fieldErrors` are omitted.

### Validation Error (`400 Bad Request`)

```json
{
  "timestamp": "2026-12-26T20:12:00.100Z",
  "status": 400,
  "error": "Bad Request",
  "code": "VALIDATION_ERROR",
  "message": "Request validation failed.",
  "path": "/api/v1/urls/analyze",
  "fieldErrors": [
    {
      "field": "url",
      "message": "URL must not be blank."
    }
  ]
}
```

### Invalid URL / Scheme (`400 Bad Request`)

```json
{
  "timestamp": "2026-12-26T20:12:05.100Z",
  "status": 400,
  "error": "Bad Request",
  "code": "INVALID_REQUEST",
  "message": "Unsupported URL scheme. Only HTTP and HTTPS are allowed.",
  "path": "/api/v1/urls/analyze"
}
```

### Rate Limit Exceeded (`429 Too Many Requests`)

Response includes `Retry-After`, `X-RateLimit-Limit`, and `X-RateLimit-Remaining: 0`.

```json
{
  "timestamp": "2026-12-26T20:12:10.100Z",
  "status": 429,
  "error": "Too Many Requests",
  "code": "RATE_LIMIT_EXCEEDED",
  "message": "Too many requests. Please retry after 1 second(s).",
  "path": "/api/v1/urls/analyze"
}
```

### Unauthorized (`401 Unauthorized` in non-`dev` profiles)

```json
{
  "timestamp": "2026-12-26T20:12:15.100Z",
  "status": 401,
  "error": "Unauthorized",
  "code": "UNAUTHORIZED",
  "message": "Authentication is required to access this resource.",
  "path": "/api/v1/urls/analyze"
}
```

### Standard Error Codes Reference

| HTTP Status | `code` | Meaning |
|---|---|---|
| `400` | `VALIDATION_ERROR` | Bean Validation failure (`fieldErrors` populated) |
| `400` | `INVALID_REQUEST` | Domain URL validation failure (unsupported scheme, invalid host/port, control chars, length) |
| `400` | `MALFORMED_REQUEST_BODY` | Missing or invalid JSON body |
| `400` | `INVALID_PARAMETER_TYPE` | Invalid path/query parameter format (e.g., malformed UUID) |
| `400` | `MISSING_PARAMETER` | Missing required query parameter |
| `401` | `UNAUTHORIZED` | Missing/invalid authentication in non-`dev` profile |
| `403` | `FORBIDDEN` | Authenticated caller lacks required permission |
| `404` | `RESOURCE_NOT_FOUND` | Unknown `analysisId` |
| `404` | `ENDPOINT_NOT_FOUND` | Unknown API route |
| `405` | `METHOD_NOT_ALLOWED` | Unsupported HTTP method for the route |
| `406` | `NOT_ACCEPTABLE` | Unsupported `Accept` media type |
| `415` | `UNSUPPORTED_MEDIA_TYPE` | Missing or non-`application/json` `Content-Type` |
| `429` | `RATE_LIMIT_EXCEEDED` | Client rate limit exceeded (see `Retry-After` header) |
| `500` | `INTERNAL_SERVER_ERROR` | Unexpected internal error (no stack trace or SQL details exposed) |
| `502` | `EXTERNAL_SERVICE_ERROR` | External dependency error (when surfaced via `ExternalServiceException`) |

---

## 6. HTTP Status Code Meanings in the Analysis Lifecycle

| Endpoint | HTTP Status | Meaning |
|---|---|---|
| `POST /api/v1/urls/analyze` | `202 Accepted` | Analysis is `PENDING` or `ANALYZING` (`NEW_ANALYSIS` or `PENDING_REUSE`). Check `Location` header and poll after `data.retryAfterSeconds`. |
| `POST /api/v1/urls/analyze` | `200 OK` | Immediate terminal response: `COMPLETED` (`CACHE_HIT`) or `FAILED` (`FAILED_COOLDOWN` or saturated-executor rejection). |
| `GET /api/v1/urls/analyses/{analysisId}` | `202 Accepted` | Analysis is still `PENDING` or `ANALYZING`. Wait `data.retryAfterSeconds` and poll again. |
| `GET /api/v1/urls/analyses/{analysisId}` | `200 OK` | Analysis reached terminal state (`COMPLETED` or `FAILED`). Stop polling and handle `data.decisionStatus`. |
| `GET /api/v1/urls/analyses/{analysisId}` | `404 Not Found` | `analysisId` does not exist. |

---

## 7. Asynchronous Analysis Lifecycle

1. **Client submits URL**: `POST /api/v1/urls/analyze`.
2. **Fast non-blocking path**: Backend validates, normalizes, SHA-256 hashes, extracts stateless lexical signals, and checks completed cache (`24h` default) and failed cooldown (`15m` default).
3. **Deduplication & background dispatch**: If no cached/cooldown entry exists, the backend acquires a per-`urlHash` stripe lock, reuses an active `PENDING`/`ANALYZING` record if present (`PENDING_REUSE`), or persists a new `PENDING` record and dispatches submission to the bounded `urlAnalysisTaskExecutor` thread pool (`NEW_ANALYSIS`).
4. **Client-driven polling**: The client polls `GET /api/v1/urls/analyses/{analysisId}` using `retryAfterSeconds` (default `5` seconds).
   - While the background worker has not yet persisted the VirusTotal analysis ID, `GET` returns `202 Accepted` without error.
   - Once the VirusTotal analysis ID is persisted, `GET` queries VirusTotal for completion, evaluates all available evidence through `MultiSignalVerdictPolicy`, persists the terminal status (`COMPLETED` or `FAILED`), and returns `200 OK`.
   - **Current limitation**: VirusTotal completion retrieval is triggered on client `GET` polling rather than by an autonomous background poller. Clients must poll `GET /api/v1/urls/analyses/{analysisId}` until HTTP `200` (with a bounded client-side timeout/max-attempts cap).

---

## 8. Analysis Status & Resolution Definitions

### `analysisStatus` (`AnalysisStatus`)

| Value | Terminal? | Meaning |
|---|---|---|
| `PENDING` | No | Accepted and persisted; waiting for or in initial background submission |
| `ANALYZING` | No | Background submission started or VirusTotal scan is actively running |
| `COMPLETED` | Yes | External analysis completed and final verdict evaluated |
| `FAILED` | Yes | Provider error, unexpected worker error, or executor saturation; never `SAFE` |

### `resolution` (`AnalysisResolution`)

| Value | Meaning |
|---|---|
| `NEW_ANALYSIS` | A new analysis record was created and queued for background processing |
| `PENDING_REUSE` | An existing in-progress (`PENDING` / `ANALYZING`) record for the same normalized URL hash was reused |
| `CACHE_HIT` | An unexpired `COMPLETED` record was served from Oracle without resubmitting to VirusTotal |
| `FAILED_COOLDOWN` | A recent `FAILED` record is still within cooldown (`phishbust.url-analysis.failed-cache-ttl`) |
| `RETRIEVED` | Returned from `GET /api/v1/urls/analyses/{analysisId}` |

---

## 9. Verdict Definitions (`decisionStatus` & `riskLevel`)

`decisionStatus` and `riskLevel` are separate concepts evaluated by `MultiSignalVerdictPolicy` (`v2-multi-signal`):

| `decisionStatus` | Typical `riskLevel` | Meaning & Recommended Client UX |
|---|---|---|
| `SAFE` | `LOW` | Fresh, complete VirusTotal evidence with sufficient engines (`>= minEnginesForSafe`), zero malicious/suspicious detections, and no contradicting high-risk signals. Safe to proceed. |
| `SUSPICIOUS` | `MEDIUM` or `HIGH` | Suspicious VirusTotal detections or elevated lexical/multi-signal indicators without confirmed malicious consensus. Warn user and show `verdictSummary` / `signals`. |
| `DANGEROUS` | `HIGH` or `CRITICAL` | Confirmed malicious detections from threat intelligence (`>= criticalMaliciousThreshold` → `CRITICAL`). Block or strongly warn user. |
| `COULD_NOT_VERIFY` | `UNKNOWN` (or `MEDIUM`/`HIGH` if strong lexical signals exist) | Analysis is still pending, failed, stale, incomplete, or lacks sufficient engines. **NEVER render as SAFE**; display an "Unverified / Caution" state. |

> **Safety invariant**: Provider failures, timeouts, stale timestamps, missing `analyzedAt` timestamps, pending states, and executor saturation **never** produce `SAFE`.

---

## 10. Required & Useful Headers

### Request Headers
- `Content-Type: application/json` (required for `POST /api/v1/urls/analyze`)
- `Accept: application/json` (recommended)
- `Origin: <allowed-origin>` (sent automatically by browsers and Chrome Extension)
- `Authorization: Bearer <token>` (reserved for future production authentication via `SecurityFilterChainCustomizer`)

### Response Headers (Exposed via CORS `Access-Control-Expose-Headers`)
- `Location`: Polling URL returned on `202 Accepted` from `POST /api/v1/urls/analyze`
- `Retry-After`: Wait duration in seconds returned on `429 Too Many Requests`
- `X-RateLimit-Limit`: Configured requests-per-minute limit for the endpoint namespace
- `X-RateLimit-Remaining`: Remaining tokens in the current client bucket

---

## 11. Authentication Requirements & Current Limitations

- **Development profile (`SPRING_PROFILES_ACTIVE=dev`)**: `DevSecurityConfig` permits `/api/**`, `/swagger-ui/**`, `/v3/api-docs/**`, `/actuator/health`, and `/actuator/info` without authentication to enable local integration.
- **Production / non-`dev` profile (`!dev`)**: `ProdSecurityConfig` **fails closed** — only `/actuator/health` (and CORS preflight `OPTIONS`) are public; every `/api/**` request returns `401 UNAUTHORIZED` (`ApiErrorResponse`) until an authentication provider is wired.
- **Extension Point**: Plug in production authentication without modifying `ProdSecurityConfig` by registering a Spring bean implementing `com.phishbust.security.SecurityFilterChainCustomizer` (e.g., Spring Security OAuth2 Resource Server / JWT verification).
- **Team Decisions Required Before Production**:
  1. Choose the identity provider / JWT issuer shared across React, .NET, and Java backend (e.g., .NET Identity / OIDC / OAuth2).
  2. Decide how the Chrome Extension authenticates users (e.g., short-lived user session / OAuth2 PKCE token; **never** embed static API keys or VirusTotal keys inside extension code).
  3. Define role/scope claims if administrative endpoints are added in future phases.

---

## 12. CORS Configuration

Configured via environment variables (`phishbust.security.cors.*`):

- `PHISHBUST_CORS_ALLOWED_ORIGINS`: Comma-separated exact origins (default empty in base `application.yml`; defaults to `http://localhost:3000,http://localhost:5173` in `application-dev.yml`).
- `PHISHBUST_CORS_ALLOW_CREDENTIALS`: `false` by default.
- `PHISHBUST_CORS_MAX_AGE`: Preflight cache duration (`3600s` default).
- Allowed methods: `GET,POST,PUT,PATCH,DELETE,OPTIONS`.
- Allowed headers: `Authorization,Content-Type,Accept,X-Requested-With`.
- Exposed headers: `Location,Retry-After,X-RateLimit-Limit,X-RateLimit-Remaining`.

**Security rules enforced**:
- Startup validation (`CorsProperties.isOriginCredentialsConfigurationValid`) **rejects** any wildcard (`*`) in `allowedOrigins` when `allowCredentials=true`.
- CORS is browser-enforced origin control only — **never** authentication.

---

## 13. Rate Limiting Behavior

Implemented in `ApiRateLimitFilter` + `InMemoryTokenBucketRateLimiter` (in-memory per JVM instance):

- Applies to `/api/**` only; `/actuator/health`, `/swagger-ui/**`, `/v3/api-docs/**`, and `OPTIONS` preflights are excluded.
- **Polling-safe bucket separation**:
  - Write/submission requests (`POST /api/v1/urls/analyze`) consume from `WRITE:<clientIp>`.
  - Read/polling requests (`GET /api/v1/urls/analyses/{analysisId}`) consume from `READ:<clientIp>`.
  - Hitting the `POST` submission burst limit therefore **does not block** polling already-accepted analyses via `GET`, while `GET` remains protected against polling abuse.
- Configurable via:
  - `PHISHBUST_RATE_LIMIT_ENABLED` (`true`)
  - `PHISHBUST_RATE_LIMIT_REQUESTS_PER_MINUTE` (`60`)
  - `PHISHBUST_RATE_LIMIT_BURST_CAPACITY` (`20`)
  - `PHISHBUST_RATE_LIMIT_MAX_BUCKETS` (`10000`, fail-closed when full)
  - `PHISHBUST_RATE_LIMIT_TRUST_FORWARDED_HEADERS` (`false` by default — `X-Forwarded-For` is ignored unless `true` AND `remoteAddr` is in `PHISHBUST_RATE_LIMIT_TRUSTED_PROXIES`).
- **Deployment limitation**: Limits are enforced **per JVM instance** and reset on restart. Distributed multi-instance enforcement is not currently implemented.

---

## 14. Integration Considerations by Client Team

### A. React Frontend
- Configure `PHISHBUST_CORS_ALLOWED_ORIGINS` with your exact dev/prod origins (e.g., `http://localhost:5173` or `https://app.phishbust.example`).
- On `202 Accepted`, read `Location` (exposed via CORS) or `data.analysisId` and poll `GET /api/v1/urls/analyses/{analysisId}` every `data.retryAfterSeconds * 1000` ms with a max retry cap (e.g., 12 attempts / 60s).
- Handle `429` by honoring the `Retry-After` header and showing a non-alarming rate-limit notice.
- Display `verdictSummary`, `verdictReasons`, `signals`, and `evidence` so users understand *why* a URL was flagged. Never display `COULD_NOT_VERIFY` as green/safe.

### B. .NET Backend Components
- Use `IHttpClientFactory` with explicit connect/request timeouts.
- Treat `POST /api/v1/urls/analyze` as safe for deduplicated submissions (same normalized URL reuses cache or active pending analysis).
- If .NET proxies requests from end users to the Java backend, either:
  1. Configure the .NET reverse proxy IP in `PHISHBUST_RATE_LIMIT_TRUSTED_PROXIES` with `PHISHBUST_RATE_LIMIT_TRUST_FORWARDED_HEADERS=true` and forward the real client IP in `X-Forwarded-For`, OR
  2. Account for the shared .NET outbound IP when tuning `PHISHBUST_RATE_LIMIT_REQUESTS_PER_MINUTE` and `PHISHBUST_RATE_LIMIT_BURST_CAPACITY`.
- Align with the Java team on the shared JWT/OIDC issuer before enabling non-`dev` deployments.

### C. Chrome Extension (Manifest V3)
- Add your exact extension origin (`chrome-extension://<32-char-extension-id>`) to `PHISHBUST_CORS_ALLOWED_ORIGINS` (never use `*` with credentials).
- Perform API requests from the MV3 background service worker with host permissions scoped strictly to the PhishBust backend origin.
- **Never** embed VirusTotal API keys, database credentials, or static backend secrets in the extension bundle.
- **Never** send passwords, cookies, or form contents — only the URL (`{ "url": "..." }`).
- Respect `retryAfterSeconds` on `202` and `Retry-After` on `429`; if the backend is unreachable or returns `COULD_NOT_VERIFY`, inform the user that verification could not be completed rather than marking the page `SAFE`.
