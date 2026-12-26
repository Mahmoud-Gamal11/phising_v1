# PhishBust Lexical URL Analysis Engine

## Overview

The Lexical URL Analysis Engine (`com.phishbust.url.lexical`) inspects validated/normalized URLs purely locally to extract explainable, provider-agnostic `SecuritySignal` records. It performs **zero external HTTP requests, zero DNS lookups, zero socket connections, and zero database writes**.

Lexical signals are **individual indicators**, not a final phishing verdict. Absence of lexical signals never classifies a URL as `SAFE`, and presence of a single lexical signal does not by itself classify a URL as `DANGEROUS`.

## Architecture

- **`ParsedUrl`**: Immutable pre-parsed URL representation (`scheme`, `rawUserInfo`, `host`, `ipv6Literal`, `port`, `rawPath`, `rawQuery`, `rawFragment`) built using `UrlValidator`'s IDN-safe URI parser.
- **`LexicalSignalExtractor`**: Extension point (`extract(ParsedUrl, Instant)` + `order()`). Spring automatically registers all `@Component` extractors.
- **`LexicalAnalysisEngine`**: Coordinates all registered extractors in deterministic order (`order()`, then class name), deduplicates signals by `code`, isolates extractor exceptions, and returns an immutable `List<SecuritySignal>`.
- **Workflow Integration**: `UrlAnalysisServiceImpl` runs `LexicalAnalysisEngine.analyze(normalizedUrl)` on every response path (`NEW_ANALYSIS`, `PENDING_REUSE`, `CACHE_HIT`, `FAILED_COOLDOWN`, and `GET /api/v1/urls/analyses/{analysisId}`), regenerating signals deterministically from the stored `normalizedUrl` without requiring additional database tables or Flyway migrations.

## Supported Signal Codes

| Code | Source | Severity | Trigger & Rationale |
|---|---|---|---|
| `IP_ADDRESS_HOST` | `LEXICAL_ANALYSIS` | `MEDIUM` | Host is a direct IPv4 or bracketed IPv6 literal rather than a domain name. |
| `UNUSUAL_URL_LENGTH` | `LEXICAL_ANALYSIS` | `LOW` | Total URL length exceeds `suspicious-url-length-threshold` (default `100`). |
| `SUSPICIOUS_KEYWORD` | `LEXICAL_ANALYSIS` | `LOW` (1 match) / `MEDIUM` (2+ matches) | Path or query tokens match configurable phishing-associated terms (auth/account/payment lures). Raw query values are never echoed. |
| `EXCESSIVE_SUBDOMAINS` | `LEXICAL_ANALYSIS` | `MEDIUM` | Subdomain depth exceeds `max-subdomain-count` (default `3`), excluding configurable multi-part public suffixes (e.g., `co.uk`, `com.au`). |
| `ENCODED_CONTROL_CHARACTERS` | `LEXICAL_ANALYSIS` | `HIGH` | Path/query/fragment contains percent-encoded ASCII control chars (`%00`–`%1F`, `%7F`). |
| `POSSIBLE_DOUBLE_ENCODING` | `LEXICAL_ANALYSIS` | `MEDIUM` | Contains nested percent-encoding (`%25XX`), indicative of obfuscation. |
| `EXCESSIVE_PERCENT_ENCODING` | `LEXICAL_ANALYSIS` | `MEDIUM` | Percent-encoded token count exceeds `max-percent-encoded-tokens` (`5`) and encoded ratio meets `max-percent-encoded-ratio` (`0.15`). |
| `UNUSUAL_HOSTNAME_LENGTH` | `LEXICAL_ANALYSIS` | `LOW` | Hostname length exceeds `suspicious-hostname-length-threshold` (`50`). |
| `EXCESSIVE_HYPHENS` | `LEXICAL_ANALYSIS` | `LOW` | Hyphen count in hostname (excluding `xn--` Punycode prefixes) exceeds `max-hostname-hyphens` (`3`). |
| `PUNYCODE_HOSTNAME` | `LEXICAL_ANALYSIS` | `INFO` | Hostname contains an `xn--` IDN label; informational only and not proof of malicious intent. |
| `URL_CONTAINS_USERINFO` | `LEXICAL_ANALYSIS` | `HIGH` | Authority contains a user-info segment (`@`), frequently abused to disguise the real host. Credentials are never exposed. |
| `SUSPICIOUS_AUTHORITY_STRUCTURE` | `LEXICAL_ANALYSIS` | `LOW` | Path contains an embedded `http://` or `https://` scheme. |

## Configuration Properties (`phishbust.url-analysis.lexical`)

| Property | Env Variable | Default |
|---|---|---|
| `enabled` | `PHISHBUST_LEXICAL_ENABLED` | `true` |
| `suspicious-url-length-threshold` | `PHISHBUST_LEXICAL_URL_LENGTH_THRESHOLD` | `100` |
| `max-subdomain-count` | `PHISHBUST_LEXICAL_MAX_SUBDOMAINS` | `3` |
| `suspicious-hostname-length-threshold` | `PHISHBUST_LEXICAL_HOSTNAME_LENGTH_THRESHOLD` | `50` |
| `max-hostname-hyphens` | `PHISHBUST_LEXICAL_MAX_HOSTNAME_HYPHENS` | `3` |
| `max-percent-encoded-tokens` | `PHISHBUST_LEXICAL_MAX_ENCODED_TOKENS` | `5` |
| `max-percent-encoded-ratio` | `PHISHBUST_LEXICAL_MAX_ENCODED_RATIO` | `0.15` |
| `suspicious-keywords` | *(YAML list)* | 21 auth/account/payment terms |
| `multi-part-public-suffixes` | *(YAML list)* | 23 common 2-part suffixes (`co.uk`, `com.au`, etc.) |

## Typosquatting Decision

Typosquatting detection is **intentionally deferred** from Phase 4. A defensible typosquatting detector requires a curated, maintainable protected-brand/domain dataset, homoglyph/confusable mapping (UTS #39), and edit-distance/brand-impersonation evaluation rules. Implementing it against a tiny hard-coded list would create false confidence and high false-positive risk. When ready, it can be added as a new `LexicalSignalExtractor` bean without changing the engine or API contracts.

## Adding Future Extractors

Implement `LexicalSignalExtractor`, annotate with `@Component`, assign an `order()`, and emit `SecuritySignal` records using `AnalysisSource.LEXICAL_ANALYSIS` (or a new source enum value for future AI/DNS modules). Spring will register it automatically in `LexicalAnalysisEngine`.

## Known Limitations

- Multi-part public suffix detection currently uses a configurable list of common 2-part suffixes rather than the full Mozilla Public Suffix List (PSL).
- Legitimate URLs with deep tracking query strings or authentication routes (e.g., `/login`) may emit `LOW` informational/lexical signals; these must be combined with threat intelligence and future AI/ML signals in a formal multi-signal `VerdictPolicy` (Phase 5).
