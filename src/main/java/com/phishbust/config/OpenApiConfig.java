package com.phishbust.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI 3 / Swagger UI metadata configuration for the PhishBust API.
 *
 * <p>Swagger UI and OpenAPI JSON are disabled by default in {@code application.yml} and enabled
 * only when the {@code dev} profile is active (or explicitly configured).
 */
@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI phishBustOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("PhishBust API")
                        .version("0.1.0")
                        .description("""
                                Backend REST API for the PhishBust browser-based phishing and malicious URL detection platform.

                                ### Asynchronous Analysis Lifecycle
                                1. Submit a URL via `POST /api/v1/urls/analyze`.
                                2. If a fresh completed result exists in cache (`CACHE_HIT`) or an active failure cooldown applies (`FAILED_COOLDOWN`), HTTP `200 OK` is returned immediately.
                                3. Otherwise, the backend persists a `PENDING` analysis record, dispatches VirusTotal submission onto a bounded background thread pool, and returns HTTP `202 Accepted` with a `Location` header pointing to `GET /api/v1/urls/analyses/{analysisId}` and a suggested `retryAfterSeconds`.
                                4. Clients poll `GET /api/v1/urls/analyses/{analysisId}` until `analysisStatus` reaches a terminal state (`COMPLETED` or `FAILED`, HTTP `200 OK`).

                                ### Security & Authentication
                                - In the `dev` profile, `/api/**`, `/swagger-ui/**`, `/v3/api-docs/**`, and `/actuator/health` are open for local integration.
                                - In non-`dev` (production) profiles, all `/api/**` endpoints fail closed (`401 Unauthorized`) until a production authentication provider is wired via `SecurityFilterChainCustomizer`.
                                - External provider secrets (such as VirusTotal API keys) remain strictly backend-only.
                                """)
                        .contact(new Contact().name("PhishBust Team")))
                .components(new Components()
                        .addSecuritySchemes("bearerAuth", new SecurityScheme()
                                .type(SecurityScheme.Type.HTTP)
                                .scheme("bearer")
                                .bearerFormat("JWT")
                                .description("Reserved extension point for future production Bearer/JWT authentication via SecurityFilterChainCustomizer. Not enforced in dev profile.")));
    }
}
