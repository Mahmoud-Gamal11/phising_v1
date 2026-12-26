package com.phishbust.integration.threatintel.virustotal.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Minimal VirusTotal v3 response contract for retrieving an existing URL report
 * ({@code GET /api/v3/urls/{id}}).
 * Kept strictly inside the integration package to isolate domain models from VirusTotal schemas.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record VirusTotalUrlReportResponse(
        Data data
) {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Data(
            String id,
            String type,
            Attributes attributes
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Attributes(
            @JsonProperty("last_analysis_date") Long lastAnalysisDate,
            @JsonProperty("last_analysis_stats") VirusTotalAnalysisResponse.Stats lastAnalysisStats
    ) {
    }
}
