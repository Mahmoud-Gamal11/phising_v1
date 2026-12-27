package com.phishbust.integration.threatintel.virustotal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishbust.config.VirusTotalProperties;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * End-to-end integration test exercising the REAL Spring-wired VirusTotal configuration,
 * {@link VirusTotalAdapter}, {@link VirusTotalClient}, {@link com.phishbust.url.service.UrlAnalysisBackgroundWorker},
 * and {@link com.phishbust.url.controller.UrlAnalysisController} against a local mocked HTTP server
 * (zero real VirusTotal calls or quota usage).
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"dev", "test"})
class VirusTotalEndToEndMockHttpIntegrationTest {

    private static final String MOCK_API_KEY = "vt-mock-e2e-secret-key-do-not-leak";

    private static HttpServer mockVtServer;
    private static final AtomicReference<String> lastApiKeyHeader = new AtomicReference<>();
    private static final AtomicReference<String> lastPostBody = new AtomicReference<>();
    private static final AtomicInteger postCount = new AtomicInteger();
    private static final AtomicInteger getCount = new AtomicInteger();
    private static volatile int nextPostStatus = 200;
    private static volatile String nextPostResponse = "{\"data\":{\"type\":\"analysis\",\"id\":\"vt-e2e-analysis-1\"}}";
    private static volatile int getResponsesQueuedBeforeComplete = 1;

    @DynamicPropertySource
    static void registerMockVirusTotalProperties(DynamicPropertyRegistry registry) throws IOException {
        if (mockVtServer == null) {
            mockVtServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            mockVtServer.createContext("/urls", exchange -> {
                postCount.incrementAndGet();
                lastApiKeyHeader.set(exchange.getRequestHeaders().getFirst("x-apikey"));
                lastPostBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                writeJson(exchange, nextPostStatus, nextPostResponse);
            });
            mockVtServer.createContext("/analyses/", exchange -> {
                int call = getCount.incrementAndGet();
                lastApiKeyHeader.set(exchange.getRequestHeaders().getFirst("x-apikey"));
                if (call <= getResponsesQueuedBeforeComplete) {
                    writeJson(exchange, 200,
                            "{\"data\":{\"id\":\"vt-e2e-analysis-1\",\"type\":\"analysis\",\"attributes\":{\"status\":\"queued\"}}}");
                } else {
                    long epochNow = System.currentTimeMillis() / 1000L;
                    writeJson(exchange, 200,
                            "{\"data\":{\"id\":\"vt-e2e-analysis-1\",\"type\":\"analysis\",\"attributes\":{"
                                    + "\"status\":\"completed\",\"date\":" + epochNow
                                    + ",\"stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":68,\"undetected\":4,\"timeout\":0}}}}");
                }
            });
            mockVtServer.start();
        }

        String baseUrl = "http://127.0.0.1:" + mockVtServer.getAddress().getPort();
        registry.add("phishbust.integration.virustotal.enabled", () -> "true");
        registry.add("phishbust.integration.virustotal.base-url", () -> " " + baseUrl + " ");
        registry.add("phishbust.integration.virustotal.api-key", () -> " " + MOCK_API_KEY + " ");
        registry.add("phishbust.integration.virustotal.max-retries", () -> "0");
    }

    @AfterAll
    static void stopServer() {
        if (mockVtServer != null) {
            mockVtServer.stop(0);
            mockVtServer = null;
        }
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private VirusTotalProperties virusTotalProperties;

    @Autowired
    private VirusTotalAdapter virusTotalAdapter;

    @BeforeEach
    void resetCounters() {
        postCount.set(0);
        getCount.set(0);
        lastApiKeyHeader.set(null);
        lastPostBody.set(null);
        nextPostStatus = 200;
        nextPostResponse = "{\"data\":{\"type\":\"analysis\",\"id\":\"vt-e2e-analysis-1\"}}";
        getResponsesQueuedBeforeComplete = 1;
    }

    @Test
    void bindsEnabledConfigurationTrimsSecretsSubmitsOnceAndCompletesViaPollingWithoutDuplicatePosts() throws Exception {
        assertThat(virusTotalProperties.enabled()).isTrue();
        assertThat(virusTotalProperties.apiKey()).isEqualTo(MOCK_API_KEY);
        assertThat(virusTotalProperties.toString()).doesNotContain(MOCK_API_KEY).contains("[REDACTED]");
        assertThat(virusTotalAdapter.isEnabled()).isTrue();

        String targetUrl = "https://vt-e2e-clean.example.test/page";
        MvcResult postResult = mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"" + targetUrl + "\"}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.data.analysisStatus").value("PENDING"))
                .andReturn();

        String analysisId = objectMapper.readTree(postResult.getResponse().getContentAsString())
                .path("data").path("analysisId").asText();

        // Wait until background worker executes POST /urls once
        long submitDeadline = System.currentTimeMillis() + 5_000L;
        while (postCount.get() == 0 && System.currentTimeMillis() < submitDeadline) {
            Thread.sleep(25);
        }
        assertThat(postCount.get()).isEqualTo(1);
        assertThat(lastApiKeyHeader.get()).isEqualTo(MOCK_API_KEY);
        assertThat(lastPostBody.get()).contains("url=https%3A%2F%2Fvt-e2e-clean.example.test%2Fpage");

        // Poll until COMPLETED (first GET returns queued -> 202, next returns completed -> 200)
        MvcResult completedResult = awaitTerminalGet(analysisId);
        String bodyStr = completedResult.getResponse().getContentAsString();
        assertThat(bodyStr).doesNotContain(MOCK_API_KEY);

        JsonNode completed = objectMapper.readTree(bodyStr).path("data");
        assertThat(completed.path("analysisStatus").asText()).isEqualTo("COMPLETED");
        assertThat(completed.path("decisionStatus").asText()).isEqualTo("SAFE");
        assertThat(completed.path("riskLevel").asText()).isEqualTo("LOW");
        assertThat(completed.path("detectionStats").path("harmlessCount").asInt()).isEqualTo(68);
        assertThat(postCount.get()).isEqualTo(1);

        // Subsequent POST hits COMPLETED cache without re-calling VirusTotal
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"" + targetUrl + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.resolution").value("CACHE_HIT"))
                .andExpect(jsonPath("$.data.decisionStatus").value("SAFE"));
        assertThat(postCount.get()).isEqualTo(1);
    }

    @Test
    void persistsRateLimit429AsFailedCouldNotVerifyWithoutLeakingApiKey() throws Exception {
        nextPostStatus = 429;
        nextPostResponse = "{\"error\":{\"code\":\"QuotaExceededError\",\"message\":\"Rate limit\"}}";

        MvcResult postResult = mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://vt-e2e-rate-limit.example.test\"}"))
                .andExpect(status().isAccepted())
                .andReturn();

        String analysisId = objectMapper.readTree(postResult.getResponse().getContentAsString())
                .path("data").path("analysisId").asText();

        MvcResult failedResult = awaitTerminalGet(analysisId);
        String bodyStr = failedResult.getResponse().getContentAsString();
        assertThat(bodyStr).doesNotContain(MOCK_API_KEY);

        JsonNode failed = objectMapper.readTree(bodyStr).path("data");
        assertThat(failed.path("analysisStatus").asText()).isEqualTo("FAILED");
        assertThat(failed.path("decisionStatus").asText()).isEqualTo("COULD_NOT_VERIFY");
        assertThat(failed.path("riskLevel").asText()).isEqualTo("UNKNOWN");
        assertThat(postCount.get()).isEqualTo(1);
    }

    private MvcResult awaitTerminalGet(String analysisId) throws Exception {
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            MvcResult result = mockMvc.perform(get("/api/v1/urls/analyses/{id}", analysisId)).andReturn();
            if (result.getResponse().getStatus() == 200) {
                return result;
            }
            Thread.sleep(30);
        }
        throw new AssertionError("Timed out waiting for analysis " + analysisId + " to reach terminal status");
    }

    private static void writeJson(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
