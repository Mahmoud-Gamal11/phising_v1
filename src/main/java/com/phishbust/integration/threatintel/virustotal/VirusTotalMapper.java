package com.phishbust.integration.threatintel.virustotal;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceResult;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalAnalysisResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlReportResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlSubmissionResponse;
import com.phishbust.url.domain.model.DetectionStats;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Translates VirusTotal API v3 DTOs into PhishBust's provider-agnostic threat intelligence models.
 */
@Component
public class VirusTotalMapper {

    /**
     * Encodes a URL into the VirusTotal v3 URL identifier format:
     * URL-safe Base64 without {@code =} padding.
     */
    public String encodeUrlId(String url) {
        if (url == null || url.isBlank()) {
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.BAD_REQUEST,
                    "URL must not be blank when encoding VirusTotal URL identifier."
            );
        }
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(url.getBytes(StandardCharsets.UTF_8));
    }

    public ThreatIntelligenceSubmission toSubmission(VirusTotalUrlSubmissionResponse response) {
        if (response == null || response.data() == null || isBlank(response.data().id())) {
            throw malformedResponse("VirusTotal submission response is missing an analysis identifier.");
        }
        return new ThreatIntelligenceSubmission(
                AnalysisSource.VIRUSTOTAL,
                response.data().id().trim(),
                AnalysisStatus.PENDING,
                Instant.now()
        );
    }

    public ThreatIntelligenceResult toAnalysisResult(VirusTotalAnalysisResponse response) {
        if (response == null || response.data() == null || response.data().attributes() == null) {
            throw malformedResponse("VirusTotal analysis response is missing required data attributes.");
        }

        VirusTotalAnalysisResponse.Data data = response.data();
        VirusTotalAnalysisResponse.Attributes attributes = data.attributes();
        AnalysisStatus status = mapStatus(attributes.status());

        DetectionStats stats;
        if (status == AnalysisStatus.COMPLETED) {
            if (attributes.stats() == null) {
                throw malformedResponse("Completed VirusTotal analysis response is missing detection statistics.");
            }
            stats = mapStats(attributes.stats());
        } else {
            stats = attributes.stats() != null ? mapStats(attributes.stats()) : DetectionStats.empty();
        }

        Instant analyzedAt = attributes.date() != null
                ? Instant.ofEpochSecond(attributes.date())
                : (status == AnalysisStatus.COMPLETED ? Instant.now() : null);

        return new ThreatIntelligenceResult(
                AnalysisSource.VIRUSTOTAL,
                data.id(),
                status,
                stats,
                analyzedAt
        );
    }

    public ThreatIntelligenceResult toUrlReportResult(VirusTotalUrlReportResponse response) {
        if (response == null
                || response.data() == null
                || isBlank(response.data().id())
                || response.data().attributes() == null
                || response.data().attributes().lastAnalysisStats() == null) {
            throw malformedResponse("VirusTotal URL report response is missing required identifier or statistics.");
        }

        VirusTotalUrlReportResponse.Data data = response.data();
        VirusTotalUrlReportResponse.Attributes attributes = data.attributes();
        DetectionStats stats = mapStats(attributes.lastAnalysisStats());
        Instant analyzedAt = attributes.lastAnalysisDate() != null
                ? Instant.ofEpochSecond(attributes.lastAnalysisDate())
                : null;

        return new ThreatIntelligenceResult(
                AnalysisSource.VIRUSTOTAL,
                data.id(),
                AnalysisStatus.COMPLETED,
                stats,
                analyzedAt
        );
    }

    private AnalysisStatus mapStatus(String rawStatus) {
        if (isBlank(rawStatus)) {
            throw malformedResponse("VirusTotal analysis response is missing status.");
        }
        return switch (rawStatus.trim().toLowerCase(Locale.ROOT)) {
            case "queued" -> AnalysisStatus.PENDING;
            case "in-progress" -> AnalysisStatus.ANALYZING;
            case "completed" -> AnalysisStatus.COMPLETED;
            default -> throw malformedResponse("VirusTotal returned an unrecognized analysis status.");
        };
    }

    private DetectionStats mapStats(VirusTotalAnalysisResponse.Stats stats) {
        int malicious = Math.max(0, stats.malicious());
        int suspicious = Math.max(0, stats.suspicious());
        int harmless = Math.max(0, stats.harmless());
        int undetected = Math.max(0, stats.undetected());
        int timeout = Math.max(0, stats.timeout());
        int total = malicious + suspicious + harmless + undetected + timeout;
        return new DetectionStats(malicious, suspicious, harmless, undetected, timeout, total);
    }

    private ThreatIntelligenceException malformedResponse(String message) {
        return new ThreatIntelligenceException(
                AnalysisSource.VIRUSTOTAL,
                ThreatIntelligenceErrorCode.MALFORMED_RESPONSE,
                message
        );
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
