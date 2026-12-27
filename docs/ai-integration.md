# PhishBust Phase 6 — AI/ML Integration Foundation

## Contract Status (Verified vs. Unimplemented)

No external AI/ML service implementation, API specification, sample request/response schema, or deployment endpoint currently exists in the repository.

- **Verified & Implemented**: Contract-independent provider abstraction (`AiAnalysisProvider`), safe disabled default (`NoOpAiAnalysisProvider`), normalized internal models (`AiAnalysisRequest`, `AiAnalysisResult`, `AiPredictionLabel`, `AiErrorCode`, `AiIntegrationException`), validated evidence mapper (`AiEvidenceMapper`), resilient coordinator (`AiAnalysisService`), startup-validated configuration (`AiIntegrationProperties`), workflow integration into `UrlAnalysisServiceImpl`, and unit/workflow tests.
- **Unimplemented (Blocked on AI Team Contract)**: Concrete external transport client (`AiAnalysisClient` / HTTP/gRPC/ONNX adapter), wire DTOs, endpoint paths, authentication headers, and live model integration tests.

## Architecture & Evidence Flow

```text
UrlAnalysisServiceImpl
   ├── LexicalAnalysisEngine       ──► SecuritySignals
   ├── UrlThreatIntelligenceOrch.  ──► VirusTotal DetectionStats
   └── AiAnalysisService           ──► AiAnalysisProvider (NoOpAiAnalysisProvider by default)
                                         │
                                         ▼
                                   AiEvidenceMapper ──► Optional<EvidenceItem> (source = AI_MODEL)
                                         │
                                         ▼
                     VerdictEvidenceContext.additionalEvidence
                                         │
                                         ▼
                          MultiSignalVerdictPolicy (v2-multi-signal)
```

## Evidence Mapping Rules (`AiEvidenceMapper`)

- `MALICIOUS` (valid score & model version & non-null timestamp) → `AVAILABLE` / `MALICIOUS` (`HIGH`).
- `SUSPICIOUS` → `AVAILABLE` / `SUSPICIOUS` (`MEDIUM`).
- `BENIGN` (calibrated probability or `allowUncalibratedCleanEvidence=true`) → `AVAILABLE` / `CLEAN` (`INFO`).
- `BENIGN` (uncalibrated by default) → `AVAILABLE` / `NEUTRAL` (`INFO`) with explicit reliability limitation.
- Missing/`UNKNOWN` label, out-of-range/`NaN` score, blank/mismatched `modelVersion`, or missing `analyzedAt` → `INCOMPLETE` / `INDETERMINATE` (never `CLEAN` or `MALICIOUS`).
- Timeouts / network / HTTP errors → `FAILED` / `INDETERMINATE` (blocks `SAFE`, never breaks VirusTotal or lexical analysis, never fabricates `MALICIOUS`).
- Disabled config (`enabled=false`) → returns `Optional.empty()` so Phase 5/5.1 behavior is unchanged.
- Policy reevaluation on cached records does **not** repeat AI inference calls.

## Configuration (`phishbust.integration.ai`)

| Property | Env Variable | Default |
|---|---|---|
| `enabled` | `PHISHBUST_AI_ENABLED` | `false` |
| `base-url` | `PHISHBUST_AI_BASE_URL` | *(empty; required when enabled=true)* |
| `connect-timeout` | `PHISHBUST_AI_CONNECT_TIMEOUT` | `3s` |
| `response-timeout` | `PHISHBUST_AI_RESPONSE_TIMEOUT` | `10s` |
| `expected-model-version` | `PHISHBUST_AI_EXPECTED_MODEL_VERSION` | *(empty)* |
| `allow-uncalibrated-clean-evidence` | `PHISHBUST_AI_ALLOW_UNCALIBRATED_CLEAN` | `false` |

## Security & Privacy

- `AiAnalysisRequest` contains only `normalizedUrl`, `urlHash`, and `lexicalSignals` — never passwords, cookies, session tokens, or the VirusTotal API key.
- Logs record only `urlHash` and `AiErrorCode` — never raw URLs, query parameters, or credentials.
- No server-side URL fetching or SSRF behavior is introduced.

## Open Questions Required from the AI Team Before Activation

1. **Model type & purpose**: Binary phishing classifier, multi-class classifier, or ensemble?
2. **Input schema**: Does the model accept a normalized URL string, pre-extracted lexical features, or both? Exact JSON field names and types?
3. **Output schema & labels**: Exact JSON fields, prediction classes/labels, and mapping to `BENIGN` / `SUSPICIOUS` / `MALICIOUS`?
4. **Score calibration**: Is the output score a calibrated probability in `[0.0, 1.0]` or an uncalibrated logit/decision score?
5. **Model versioning**: Field name and format for model version returned in every response?
6. **Protocol & endpoint**: HTTP REST (`POST /...`), gRPC, or local ONNX? Base URL and exact route path?
7. **Authentication**: None (private VPC), Bearer/JWT, or service API key header?
8. **Latency SLA & retry semantics**: Expected p95 latency, safe timeout budgets, and whether inference requests are idempotent?

## Steps to Activate Real AI Inference Once Contract Is Delivered

1. Implement a concrete `@Component` bean implementing `AiAnalysisProvider` (and its wire DTOs/client isolated in `com.phishbust.integration.ai.<provider>`), which automatically replaces `NoOpAiAnalysisProvider`.
2. Add mocked HTTP integration tests against the verified AI contract.
3. Configure `PHISHBUST_AI_ENABLED=true`, `PHISHBUST_AI_BASE_URL`, timeouts, and `PHISHBUST_AI_EXPECTED_MODEL_VERSION` via environment variables.
