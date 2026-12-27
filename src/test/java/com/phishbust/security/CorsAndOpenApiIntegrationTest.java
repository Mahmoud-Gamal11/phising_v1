package com.phishbust.security;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"dev", "test"})
@TestPropertySource(properties = {
        "phishbust.security.cors.allowed-origins=http://localhost:3000,chrome-extension://abcdefghijklmnopabcdefghijklmnop"
})
class CorsAndOpenApiIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void allowsConfiguredReactAndChromeExtensionOriginsAndExposesClientHeaders() throws Exception {
        mockMvc.perform(options("/api/v1/urls/analyze")
                        .header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "Content-Type,Authorization"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));

        mockMvc.perform(options("/api/v1/urls/analyze")
                        .header("Origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "Content-Type"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop"));

        mockMvc.perform(get("/api/v1/urls/analyses/00000000-0000-0000-0000-000000000000")
                        .header("Origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop"))
                .andExpect(status().isNotFound())
                .andExpect(header().string("Access-Control-Allow-Origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop"))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("Location")))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("Retry-After")))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("X-RateLimit-Remaining")));
    }

    @Test
    void rejectsDisallowedOriginWithoutAllowOriginHeader() throws Exception {
        mockMvc.perform(options("/api/v1/urls/analyze")
                        .header("Origin", "https://untrusted.example")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    }

    @Test
    void exposesAccurateOpenApiSpecificationForImplementedEndpointsAndSchemas() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.info.title").value("PhishBust API"))
                .andExpect(jsonPath("$.paths['/api/v1/urls/analyze'].post.responses['202']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/urls/analyze'].post.responses['200']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/urls/analyze'].post.responses['400']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/urls/analyze'].post.responses['429']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/urls/analyses/{analysisId}'].get.responses['202']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/urls/analyses/{analysisId}'].get.responses['404']").exists())
                .andExpect(jsonPath("$.components.schemas.ApiErrorResponse").exists())
                .andExpect(jsonPath("$.components.schemas.UrlAnalysisResponse").exists())
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"));
    }
}
