# PhishBust Multi-Signal Verdict Policy & Risk Assessment (Phase 5)

## Overview

`MultiSignalVerdictPolicy` (`v2-multi-signal`) is an explainable, rule-based decision engine that combines threat intelligence evidence (`VirusTotalEvidenceEvaluator`), lexical URL signals (`LexicalEvidenceEvaluator`), and future pluggable evidence sources (`VerdictEvidenceContext.additionalEvidence`) without arbitrary weighted sums.

## Decision Status & Risk Level Matrix

| DecisionStatus | Allowed RiskLevels | Meaning |
|---|---|---|
| `SAFE` | `LOW` | High-confidence clean outcome meeting all strict SAFE eligibility criteria. |
| `SUSPICIOUS` | `MEDIUM`, `HIGH` | Credible warning signs or conflicting evidence without definitive malicious consensus. |
| `DANGEROUS` | `HIGH`, `CRITICAL` | Credible positive malicious evidence (`CRITICAL` when malicious consensus ≥ `criticalMaliciousThreshold` or corroborated by `HIGH` lexical severity). |
| `COULD_NOT_VERIFY` | `UNKNOWN` | Unavailable, failed, stale, incomplete, or weak-indicator evidence insufficient to prove safety. |
| `null` (in-progress) | `null` | Threat intelligence is `PENDING`/`ANALYZING` and no `HIGH` local anomaly requires early warning. |

## Ordered Decision Rules (`v2-multi-signal`)

1. **Positive Malicious Evidence → `DANGEROUS`**: Any credible `MALICIOUS` evidence produces `DANGEROUS` (`CRITICAL` if `maliciousCount >= critical-malicious-threshold` or corroborated by `HIGH` lexical signals; else `HIGH`). Never overridden by absent/clean lexical signals.
2. **Pending Primary Threat Intelligence**: If VirusTotal is `PENDING`/`ANALYZING`, never returns `SAFE`. Emits `SUSPICIOUS`/`HIGH` immediately if `HIGH` lexical anomalies exist; otherwise remains in-progress (`null`).
3. **Conflicting Evidence → `SUSPICIOUS`**: If VirusTotal is `CLEAN` but lexical/additional evidence is `SUSPICIOUS`, conservatively returns `SUSPICIOUS` (`HIGH` or `MEDIUM`) with an explicit conflict explanation.
4. **Suspicious Evidence → `SUSPICIOUS`**: VirusTotal `suspiciousCount > 0` or suspicious local/additional evidence returns `SUSPICIOUS` (`HIGH` if `HIGH` severity or 2+ suspicious sources; else `MEDIUM`).
5. **Strict `SAFE` Eligibility → `SAFE` / `LOW`**: Returned ONLY when ALL conditions hold:
   - `phishbust.url-analysis.verdict.allow-safe-classification=true`
   - VirusTotal is `COMPLETED` with a **non-null** `analyzedAt` timestamp within `evidence-max-age` (default `24h`), `totalEngines >= min-engines-for-safe` (default `20`), `harmlessCount > 0`, `maliciousCount == 0`, `suspiciousCount == 0`
   - Lexical analysis is enabled and emits zero `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` signals (0 signals or `INFO`-only such as `PUNYCODE_HOSTNAME`)
   - All `additionalEvidence` items are `AVAILABLE` and `CLEAN`/`NEUTRAL`
6. **Conservative Fallback → `COULD_NOT_VERIFY` / `UNKNOWN`**: Failed, unavailable, stale, incomplete VT coverage, missing `analyzedAt` timestamp, disabled `allowSafeClassification`, or clean VT with a weak `LOW` lexical indicator.

## Lexical Signal Correlation

`LexicalEvidenceEvaluator` groups correlated signals into semantic categories (`LENGTH`, `HOSTNAME_COMPLEXITY`, `IDN_INFO`, `IP_HOST`, `KEYWORDS`, `OBFUSCATION`, `AUTHORITY`) so correlated `LOW` signals (such as `UNUSUAL_URL_LENGTH` + `UNUSUAL_HOSTNAME_LENGTH`) are not double-counted as independent suspicious evidence.

## Policy Versioning & Automatic Reevaluation

- Flyway migration `V2__add_verdict_policy_versioning.sql` adds `verdict_policy_version`, `verdict_evaluated_at`, and `verdict_summary` to `url_analysis_records` (non-destructive; legacy rows start with `NULL`).
- `UrlAnalysisServiceImpl` persists a new verdict ONLY when `decisionStatus == null` or `!verdictPolicy.policyVersion().equals(record.getVerdictPolicyVersion())`.
- Reevaluation uses existing persisted VirusTotal stats and freshly generated lexical signals — **zero duplicate VirusTotal calls**, and `analyzedAt` / `cacheExpiresAt` are never modified.

## Missing, Incomplete, and Stale Evidence Timestamps

- **Missing `analyzedAt` (`null`)**: Never treated as fresh. When `maliciousCount == 0` and `suspiciousCount == 0`, `VirusTotalEvidenceEvaluator` classifies the evidence as `EvidenceAvailability.INCOMPLETE` and `EvidenceAssessment.INDETERMINATE`, preventing a `SAFE` decision (producing `COULD_NOT_VERIFY` / `UNKNOWN`, or `SUSPICIOUS` if lexical indicators are suspicious) without fabricating false `MALICIOUS` evidence. Positive malicious detections remain `MALICIOUS` (`DANGEROUS`) even if `analyzedAt` is missing.
- **Stale `analyzedAt` (older than `evidence-max-age`)**: Classified as `EvidenceAvailability.STALE` (`INDETERMINATE` when clean), blocking `SAFE` eligibility.
- **Legacy records**: Pre-V2 database rows with `verdict_policy_version IS NULL` and `analyzed_at IS NULL` are reevaluated locally without submitting duplicate VirusTotal requests and without modifying `analyzed_at` or `cache_expires_at`.

## Configuration (`phishbust.url-analysis.verdict`)

| Property | Env Variable | Default |
|---|---|---|
| `allow-safe-classification` | `PHISHBUST_VERDICT_ALLOW_SAFE` | `true` |
| `evidence-max-age` | `PHISHBUST_VERDICT_EVIDENCE_MAX_AGE` | `24h` |
| `min-engines-for-safe` | `PHISHBUST_VERDICT_MIN_ENGINES_FOR_SAFE` | `20` |
| `critical-malicious-threshold` | `PHISHBUST_VERDICT_CRITICAL_MALICIOUS_THRESHOLD` | `5` |

> **Provisional Thresholds Notice**: The default values for `min-engines-for-safe` (`20`), `critical-malicious-threshold` (`5`), and `evidence-max-age` (`24h`) are **provisional conservative engineering heuristics**, not scientifically validated thresholds. They must be empirically calibrated against a representative labeled dataset of phishing and benign URLs in a future evaluation phase.

## Phase 6 AI/ML Extension Point

Future AI/ML classifiers can emit typed `EvidenceItem` records into `VerdictEvidenceContext.additionalEvidence` without modifying `MultiSignalVerdictPolicy`'s core decision chain.
