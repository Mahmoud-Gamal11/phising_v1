package com.phishbust.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI 3 / Swagger UI metadata configuration for the PhishBust API.
 */
@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI phishBustOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("PhishBust API")
                        .version("0.1.0")
                        .description("Backend API for the PhishBust browser-based phishing protection system.")
                        .contact(new Contact().name("PhishBust Team")));
    }
}
