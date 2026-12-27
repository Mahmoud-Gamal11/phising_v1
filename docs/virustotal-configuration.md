# VirusTotal API v3 Configuration & Troubleshooting Guide

This guide explains how to configure, enable, verify, and troubleshoot the VirusTotal API v3 threat intelligence integration in the PhishBust Java Backend.

---

## 1. Environment Variables & Spring Properties

VirusTotal integration is **disabled by default** (`phishbust.integration.virustotal.enabled=false`) so the backend starts safely when credentials are not yet configured.

| Spring Property | Environment Variable | Default | Required When Enabled |
|---|---|---|---|
| `phishbust.integration.virustotal.enabled` | `VIRUSTOTAL_ENABLED` | `false` | Yes — set to `true` |
| `phishbust.integration.virustotal.api-key` | `VIRUSTOTAL_API_KEY` | *(empty)* | Yes — valid VirusTotal API v3 key |
| `phishbust.integration.virustotal.base-url` | `VIRUSTOTAL_BASE_URL` | `https://www.virustotal.com/api/v3` | Optional |
| `phishbust.integration.virustotal.connect-timeout` | `VIRUSTOTAL_CONNECT_TIMEOUT` | `5s` | Optional |
| `phishbust.integration.virustotal.response-timeout` | `VIRUSTOTAL_RESPONSE_TIMEOUT` | `15s` | Optional |
| `phishbust.integration.virustotal.poll-interval` | `VIRUSTOTAL_POLL_INTERVAL` | `5s` | Optional |
| `phishbust.integration.virustotal.max-poll-attempts` | `VIRUSTOTAL_MAX_POLL_ATTEMPTS` | `6` | Optional |
| `phishbust.integration.virustotal.max-retries` | `VIRUSTOTAL_MAX_RETRIES` | `1` (GET only; POST is never retried) | Optional |
| `phishbust.integration.virustotal.retry-backoff` | `VIRUSTOTAL_RETRY_BACKOFF` | `500ms` | Optional |

> **Security Rule**: Never hardcode `VIRUSTOTAL_API_KEY` in `application.yml`, `application-dev.yml`, source code, Git commits, React frontend, or Chrome Extension bundles. Always inject it via environment variables.

---

## 2. Running Locally in `dev` Profile (IntelliJ IDEA)

1. **Select Java 21 LTS (recommended)**:
   - Project target in `pom.xml` is **Java 21**.
   - In IntelliJ: **File → Project Structure → Project → SDK** → select `temurin-21.0.12` (Java 21).
   - In your Run Configuration (**Run → Edit Configurations → PhishBustApplication**): set **Build and run** JDK to `temurin-21.0.12` (avoid non-LTS JDK 27).
2. **Set Environment Variables in the Run Configuration**:
   - Click **Modify options → Environment variables** (or edit the **Environment variables** field).
   - Configure:
     ```text
     SPRING_PROFILES_ACTIVE=dev
     DB_URL=jdbc:oracle:thin:@//localhost:1521/FREEPDB1
     DB_USERNAME=phishbust
     DB_PASSWORD=<your-oracle-password>
     VIRUSTOTAL_ENABLED=true
     VIRUSTOTAL_API_KEY=<your-virustotal-api-key>
     ```
   - Alternatively, set `VIRUSTOTAL_ENABLED` and `VIRUSTOTAL_API_KEY` as Windows User Environment Variables and **restart IntelliJ IDEA** so it inherits the updated environment.

> Note: Spring Boot does **not** automatically read `.env` files. Variables must be set in the IntelliJ Run Configuration, shell session, or OS environment.

---

## 3. Verifying Provider Status at Startup

Check the application startup log for `VirusTotalAdapter`:

- **Enabled**:
  ```text
  INFO  ... c.p.i.t.v.VirusTotalAdapter - VirusTotal threat intelligence provider is ENABLED (baseUrl=https://www.virustotal.com/api/v3, apiKey=[CONFIGURED]).
  ```
- **Disabled (missing toggle)**:
  ```text
  WARN  ... c.p.i.t.v.VirusTotalAdapter - VirusTotal threat intelligence provider is DISABLED (phishbust.integration.virustotal.enabled=false). Set VIRUSTOTAL_ENABLED=true and VIRUSTOTAL_API_KEY in your environment to enable live URL scanning.
  ```
- **Enabled without API key (fail-fast)**:
  Application startup fails immediately with `BindValidationException`:
  `VirusTotal API key (VIRUSTOTAL_API_KEY) must be configured when VirusTotal integration is enabled.`

The API key value is never printed to logs, API responses, or exception messages.

---

## 4. Manual Verification with Postman

### Step 1: Submit a harmless public test URL
```http
POST http://localhost:8080/api/v1/urls/analyze
Content-Type: application/json
Accept: application/json

{
  "url": "https://example.com"
}
```
- Expected: `202 Accepted` with `Location: http://localhost:8080/api/v1/urls/analyses/<analysisId>`, `analysisStatus: "PENDING"`, `resolution: "NEW_ANALYSIS"`.
- *(Tip: If you tested `https://example.com` within the last 15 minutes while VirusTotal was disabled, its failed cooldown record will return `FAILED_COOLDOWN` for up to 15 minutes. Test a fresh URL such as `https://example.com/?vt-check=1` or wait for cooldown expiry.)*

### Step 2: Poll for completion
Wait ~5 seconds (`retryAfterSeconds`), then send:
```http
GET http://localhost:8080/api/v1/urls/analyses/<analysisId>
Accept: application/json
```
- While VirusTotal is still scanning: `202 Accepted` (`analysisStatus: "ANALYZING"`). Repeat after 5 seconds.
- Once finished: `200 OK` with `analysisStatus: "COMPLETED"`, `decisionStatus` (e.g. `SAFE` for a clean site with sufficient engines), `riskLevel`, and populated `detectionStats`.

### Step 3: Verify cache hit (no duplicate VirusTotal call)
Re-submit the exact same URL via `POST /api/v1/urls/analyze`:
- Expected: `200 OK` immediately with `resolution: "CACHE_HIT"`.

---

## 5. Troubleshooting

| Symptom / Log Code | Cause | Resolution |
|---|---|---|
| `PROVIDER_DISABLED` | `VIRUSTOTAL_ENABLED` is `false` or unset | Set `VIRUSTOTAL_ENABLED=true` and `VIRUSTOTAL_API_KEY=<key>`, then restart the backend |
| Startup fails with `VIRUSTOTAL_API_KEY must be configured` | `VIRUSTOTAL_ENABLED=true` but `VIRUSTOTAL_API_KEY` is blank or missing | Export a non-blank `VIRUSTOTAL_API_KEY` |
| `INVALID_API_KEY` (HTTP 401 from VT) | Invalid or revoked VirusTotal API key | Verify your VirusTotal API v3 key in your VirusTotal account |
| `RATE_LIMITED` (HTTP 429 from VT) | Free VirusTotal tier quota exceeded (typically 4 requests/minute, 500/day) | Wait before submitting new URLs; PhishBust never retries HTTP 429 and enforces `FAILED_COOLDOWN` (`15m` default) |
| `resolution: "FAILED_COOLDOWN"` after enabling VT | Same URL recently failed while provider was disabled | Wait for `retryAfterSeconds` or test a different URL |
