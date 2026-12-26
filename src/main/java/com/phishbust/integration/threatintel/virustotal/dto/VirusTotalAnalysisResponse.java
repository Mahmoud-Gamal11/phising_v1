package com.phishbust.integration.threatintel.virustotal.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Minimal VirusTotal v3 response contract for retrieving an analysis report
 * ({@code GET /api/v3/analyses/{id}}).
 * Kept strictly inside the integration package to isolate domain models from VirusTotal schemas.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record VirusTotalAnalysisResponse(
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
            String status,
            Long date,
            Stats stats
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Stats(
            int malicious,
            int suspicious,
            int harmless,
            int undetected,
            @JsonProperty("timeout") int timeout
    ) {
    }
}
