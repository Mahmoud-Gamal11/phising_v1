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

        mockMvc.perform(get("/api/v1/urls/analyses/{id}", analysisId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.analysisId").value(analysisId))
                .andExpect(jsonPath("$.data.analysisStatus").value("COMPLETED"))
                .andExpect(jsonPath("$.data.decisionStatus").value("DANGEROUS"))
                .andExpect(jsonPath("$.data.detectionStats.maliciousCount").value(4))
                .andExpect(jsonPath("$.data.signals[0].code").value("SUSPICIOUS_KEYWORD"));

        // Subsequent POST for same URL (different host casing) hits COMPLETED cache and preserves lexical signals
        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"HTTPS://WORKFLOW-E2E.EXAMPLE.TEST:443/login?ref=1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.analysisId").value(analysisId))
                .andExpect(jsonPath("$.data.resolution").value("CACHE_HIT"))
                .andExpect(jsonPath("$.data.decisionStatus").value("DANGEROUS"))
                .andExpect(jsonPath("$.data.signals[0].code").value("SUSPICIOUS_KEYWORD"));
    }

    @Test
    void returnsCouldNotVerifyWhenProviderFailsNeverSafe() throws Exception {
        when(threatIntelligenceProvider.submitUrl(anyString())).thenThrow(
                new ThreatIntelligenceException(
                        AnalysisSource.VIRUSTOTAL, ThreatIntelligenceErrorCode.PROVIDER_SERVER_ERROR, "Provider down"
                )
        );

        mockMvc.perform(post("/api/v1/urls/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://provider-fail.example.test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.analysisStatus").value("FAILED"))
                .andExpect(jsonPath("$.data.decisionStatus").value("COULD_NOT_VERIFY"))
                .andExpect(jsonPath("$.data.riskLevel").value("UNKNOWN"))
                .andExpect(jsonPath("$.data.retryAfterSeconds").isNumber());
    }

    @Test
    void returns404ForUnknownAnalysisId() throws Exception {
        mockMvc.perform(get("/api/v1/urls/analyses/{id}", UUID.randomUUID()))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.code").value("RESOURCE_NOT_FOUND"));
    }
}
