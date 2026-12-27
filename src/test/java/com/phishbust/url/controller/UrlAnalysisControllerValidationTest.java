package com.phishbust.url.controller;

import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceResult;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.url.domain.model.DetectionStats;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"dev", "test"})
class UrlAnalysisControllerValidationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private ThreatIntelligenceProvider threatIntelligenceProvider;

    @Test
    void returns400WithFieldErrorsWhenUrlIsBlank() throws Exception {
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.fieldErrors[0].field").value("url"));
    }

    @Test
    void returns400WhenUrlUsesUnsupportedScheme() throws Exception {
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"javascript:alert(1)\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void acceptsNewUrlWith202AndRetrievesCompletedResultWith200AndServesCacheHit() throws Exception {
        String url = "https://workflow-e2e.example.test/login?ref=1";
        when(threatIntelligenceProvider.submitUrl(url)).thenReturn(
                new ThreatIntelligenceSubmission(
                        AnalysisSource.VIRUSTOTAL, "vt-e2e-1", AnalysisStatus.PENDING, Instant.now()
                )
        );
        when(threatIntelligenceProvider.getAnalysis("vt-e2e-1")).thenReturn(
                new ThreatIntelligenceResult(
                        AnalysisSource.VIRUSTOTAL,
                        "vt-e2e-1",
                        AnalysisStatus.COMPLETED,
                        new DetectionStats(4, 1, 60, 8, 0, 73),
                        Instant.now()
                )
        );

        MvcResult postResult = mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"" + url + "\"}"))
                .andExpect(status().isAccepted())
                .andExpect(header().string("Location", containsString("/api/v1/urls/analyses/")))
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.analysisStatus").value("PENDING"))
                .andExpect(jsonPath("$.data.resolution").value("NEW_ANALYSIS"))
                .andExpect(jsonPath("$.data.retryAfterSeconds").isNumber())
                .andExpect(jsonPath("$.data.signals[0].code").value("SUSPICIOUS_KEYWORD"))
                .andExpect(jsonPath("$.data.signals[0].source").value("LEXICAL_ANALYSIS"))
                .andReturn();

        JsonNode root = objectMapper.readTree(postResult.getResponse().getContentAsString());
        String analysisId = root.path("data").path("analysisId").asText();

        // Poll GET deterministically until background worker finishes submission and GET refreshes to 200 COMPLETED
        MvcResult completedResult = awaitTerminalGet(analysisId);
        JsonNode completedBody = objectMapper.readTree(completedResult.getResponse().getContentAsString());
        org.assertj.core.api.Assertions.assertThat(completedBody.path("data").path("analysisId").asText()).isEqualTo(analysisId);
        org.assertj.core.api.Assertions.assertThat(completedBody.path("data").path("analysisStatus").asText()).isEqualTo("COMPLETED");
        org.assertj.core.api.Assertions.assertThat(completedBody.path("data").path("decisionStatus").asText()).isEqualTo("DANGEROUS");
        org.assertj.core.api.Assertions.assertThat(completedBody.path("data").path("riskLevel").asText()).isEqualTo("HIGH");
        org.assertj.core.api.Assertions.assertThat(completedBody.path("data").path("verdictPolicyVersion").asText()).isEqualTo("v2-multi-signal");
        org.assertj.core.api.Assertions.assertThat(completedBody.path("data").path("detectionStats").path("maliciousCount").asInt()).isEqualTo(4);
        org.assertj.core.api.Assertions.assertThat(completedBody.path("data").path("signals").get(0).path("code").asText()).isEqualTo("SUSPICIOUS_KEYWORD");

        // Subsequent POST for same URL (different host casing) hits COMPLETED cache and preserves lexical signals
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"HTTPS://WORKFLOW-E2E.EXAMPLE.TEST:443/login?ref=1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.analysisId").value(analysisId))
                .andExpect(jsonPath("$.data.resolution").value("CACHE_HIT"))
                .andExpect(jsonPath("$.data.decisionStatus").value("DANGEROUS"))
                .andExpect(jsonPath("$.data.verdictPolicyVersion").value("v2-multi-signal"))
                .andExpect(jsonPath("$.data.signals[0].code").value("SUSPICIOUS_KEYWORD"));
    }

    @Test
    void returnsCouldNotVerifyWhenBackgroundProviderFailsNeverSafe() throws Exception {
        when(threatIntelligenceProvider.submitUrl(anyString())).thenThrow(
                new ThreatIntelligenceException(
                        AnalysisSource.VIRUSTOTAL, ThreatIntelligenceErrorCode.PROVIDER_SERVER_ERROR, "Provider down"
                )
        );

        MvcResult postResult = mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://provider-fail.example.test\"}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.data.analysisStatus").value("PENDING"))
                .andReturn();

        String analysisId = objectMapper.readTree(postResult.getResponse().getContentAsString())
                .path("data").path("analysisId").asText();

        MvcResult failedResult = awaitTerminalGet(analysisId);
        JsonNode failedBody = objectMapper.readTree(failedResult.getResponse().getContentAsString());
        org.assertj.core.api.Assertions.assertThat(failedBody.path("data").path("analysisStatus").asText()).isEqualTo("FAILED");
        org.assertj.core.api.Assertions.assertThat(failedBody.path("data").path("decisionStatus").asText()).isEqualTo("COULD_NOT_VERIFY");
        org.assertj.core.api.Assertions.assertThat(failedBody.path("data").path("riskLevel").asText()).isEqualTo("UNKNOWN");
        org.assertj.core.api.Assertions.assertThat(failedBody.path("data").path("verdictPolicyVersion").asText()).isEqualTo("v2-multi-signal");
        org.assertj.core.api.Assertions.assertThat(failedBody.path("data").path("evidence").get(0).path("availability").asText()).isEqualTo("FAILED");
    }

    private MvcResult awaitTerminalGet(String analysisId) throws Exception {
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            MvcResult result = mockMvc.perform(get("/api/v1/urls/analyses/{id}", analysisId)).andReturn();
            if (result.getResponse().getStatus() == 200) {
                return result;
            }
            Thread.sleep(25);
        }
        throw new AssertionError("Timed out waiting for async analysis " + analysisId + " to reach terminal status");
    }

    @Test
    void returns404ForUnknownAnalysisId() throws Exception {
        mockMvc.perform(get("/api/v1/urls/analyses/{id}", UUID.randomUUID()))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.code").value("RESOURCE_NOT_FOUND"));
    }

    @Test
    void returnsStandardized4xxErrorsForMalformedJsonInvalidUuidMethodNotAllowedAndUnsupportedMediaType() throws Exception {
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{invalid-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.code").value("MALFORMED_REQUEST_BODY"));

        mockMvc.perform(get("/api/v1/urls/analyses/not-a-valid-uuid"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.code").value("INVALID_PARAMETER_TYPE"));

        mockMvc.perform(get("/api/v1/urls/analyze"))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.status").value(405))
                .andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"));

        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("https://example.com"))
                .andExpect(status().isUnsupportedMediaType())
                .andExpect(jsonPath("$.status").value(415))
                .andExpect(jsonPath("$.code").value("UNSUPPORTED_MEDIA_TYPE"));

        mockMvc.perform(get("/api/v1/urls/does-not-exist"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.code").value("ENDPOINT_NOT_FOUND"));
    }
}
