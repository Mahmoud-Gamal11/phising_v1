package com.phishbust.integration.threatintel.virustotal.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Minimal VirusTotal v3 response contract for URL submission ({@code POST /api/v3/urls}).
 * Kept strictly inside the integration package to isolate domain models from VirusTotal schemas.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record VirusTotalUrlSubmissionResponse(
        Data data
) {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Data(
            String type,
            String id
    ) {
    }
}
