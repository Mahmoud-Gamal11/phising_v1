# PhishBust Backend

Modular monolith Java 21 / Spring Boot 3.4.5 backend for **PhishBust**, a browser-based phishing and malicious URL protection platform backed by **Oracle AI Database 26ai Free**, **VirusTotal API v3**, a deterministic **Lexical URL Analysis Engine**, and a **Multi-Signal Verdict Policy**.

## Tech Stack

- **Runtime & Build**: Java 21 LTS, Maven Wrapper (`./mvnw` / `.\mvnw.cmd`)
- **Framework**: Spring Boot 3.4.5 (Servlet Web, WebFlux `WebClient`, Spring Data JPA, Spring Security, Validation, Actuator)
- **Database**: Oracle AI Database 26ai Free (`ojdbc11`, Flyway migrations `V1`–`V3`); H2 `MODE=Oracle` for offline automated tests only
- **API Docs**: Springdoc OpenAPI 3 / Swagger UI (`dev` profile)

## Required Environment Variables (`dev` Profile)

Copy [.env.example](.env.example) as a reference and configure environment variables in your shell or IntelliJ Run Configuration (Spring Boot does not auto-load `.env`):

```text
SPRING_PROFILES_ACTIVE=dev
DB_URL=jdbc:oracle:thin:@//localhost:1521/FREEPDB1
DB_USERNAME=phishbust
DB_PASSWORD=<your-oracle-password>
VIRUSTOTAL_ENABLED=true
VIRUSTOTAL_API_KEY=<your-virustotal-api-key>
```

- VirusTotal defaults to `VIRUSTOTAL_ENABLED=false` so the backend starts safely without external credentials.
- Never commit real database passwords or VirusTotal API keys.

## Running Locally

```powershell
# Ensure Java 21 is active
$env:JAVA_HOME = "C:\Users\Mahmoud\.jdks\temurin-21.0.12"
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

# Run offline tests and package
.\mvnw.cmd clean verify

# Run opt-in real Oracle integration tests (requires Oracle DB env vars)
$env:PHISHBUST_ORACLE_IT = "true"
.\mvnw.cmd test "-Dtest=OracleIntegrationTest" "-Dsurefire.failIfNoSpecifiedTests=false"
```

## Documentation

- [API Integration Guide (React, .NET, Chrome Extension)](docs/api-integration-guide.md)
- [VirusTotal Configuration & Troubleshooting](docs/virustotal-configuration.md)
- [Asynchronous Analysis & Background Processing](docs/async-analysis.md)
- [Multi-Signal Verdict Policy](docs/verdict-policy.md)
- [Lexical URL Analysis Engine](docs/lexical-analysis.md)
- [AI/ML Integration Foundation](docs/ai-integration.md)
- [Hardening & Readiness](docs/hardening-and-readiness.md)
