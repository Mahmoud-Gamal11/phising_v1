package com.phishbust.security.ratelimit;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"dev", "test"})
@TestPropertySource(properties = {
        "phishbust.rate-limit.enabled=true",
        "phishbust.rate-limit.requests-per-minute=60",
        "phishbust.rate-limit.burst-capacity=2",
        "phishbust.rate-limit.trust-forwarded-headers=false"
})
class ApiRateLimitFilterIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void returns429WithStandardApiErrorResponseWhenBurstExceededAndExcludesActuatorHealth() throws Exception {
        String clientIp = "198.51.100.77";

        // First 2 POST requests are allowed by burstCapacity=2 (returns 400 validation error from controller)
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(header().string("X-RateLimit-Limit", "60"))
                .andExpect(header().exists("X-RateLimit-Remaining"));

        mockMvc.perform(post("/api/v1/urls/analyze")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(header().string("X-RateLimit-Limit", "60"))
                .andExpect(header().string("X-RateLimit-Remaining", "0"));

        // 3rd immediate POST request is rate-limited with 429 + Retry-After + ApiErrorResponse
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"   \"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(header().string("X-RateLimit-Limit", "60"))
                .andExpect(jsonPath("$.status").value(429))
                .andExpect(jsonPath("$.code").value("RATE_LIMIT_EXCEEDED"))
                .andExpect(jsonPath("$.path").value("/api/v1/urls/analyze"));

        // Legitimate GET polling uses its own READ bucket and is NOT blocked by POST exhaustion
        String randomId = "11111111-1111-1111-1111-111111111111";
        mockMvc.perform(get("/api/v1/urls/analyses/{id}", randomId)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isNotFound())
                .andExpect(header().string("X-RateLimit-Limit", "60"))
                .andExpect(header().string("X-RateLimit-Remaining", "1"));

        mockMvc.perform(get("/api/v1/urls/analyses/{id}", randomId)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isNotFound())
                .andExpect(header().string("X-RateLimit-Remaining", "0"));

        // Excessive GET polling is still bounded and returns 429 once its READ bucket is exhausted
        mockMvc.perform(get("/api/v1/urls/analyses/{id}", randomId)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.code").value("RATE_LIMIT_EXCEEDED"));

        // Actuator health remains excluded from rate limiting
        mockMvc.perform(get("/actuator/health")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isOk());

        // CORS preflight OPTIONS remains excluded from rate limiting
        mockMvc.perform(options("/api/v1/urls/analyze")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; })
                        .header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isOk());
    }
}
