package com.phishbust.integration.threatintel.virustotal;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.VirusTotalProperties;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.ThreatIntelligenceProvider;
import com.phishbust.integration.threatintel.ThreatIntelligenceResult;
import com.phishbust.integration.threatintel.ThreatIntelligenceSubmission;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalAnalysisResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlSubmissionResponse;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * VirusTotal API v3 adapter implementing the provider-agnostic {@link ThreatIntelligenceProvider} port.
 */
@Component
public class VirusTotalAdapter implements ThreatIntelligenceProvider {

    private static final Logger log = LoggerFactory.getLogger(VirusTotalAdapter.class);

    private final VirusTotalClient client;
    private final VirusTotalMapper mapper;
    private final VirusTotalProperties properties;

    public VirusTotalAdapter(
            VirusTotalClient client,
            VirusTotalMapper mapper,
            VirusTotalProperties properties
    ) {
        this.client = client;
        this.mapper = mapper;
        this.properties = properties;
        logProviderStatus(properties);
    }

    private void logProviderStatus(VirusTotalProperties props) {
        if (props.enabled()) {
            log.info("VirusTotal threat intelligence provider is ENABLED (baseUrl={}, apiKey=[CONFIGURED]).",
                    props.baseUrl());
        } else if (props.apiKey() != null && !props.apiKey().isBlank()) {
            log.warn("VirusTotal threat intelligence provider is DISABLED "
                    + "(phishbust.integration.virustotal.enabled=false) even though VIRUSTOTAL_API_KEY is present. "
                    + "Set VIRUSTOTAL_ENABLED=true in your environment to enable live URL scanning.");
        } else {
            log.warn("VirusTotal threat intelligence provider is DISABLED "
                    + "(phishbust.integration.virustotal.enabled=false). "
                    + "Set VIRUSTOTAL_ENABLED=true and VIRUSTOTAL_API_KEY in your environment to enable live URL scanning.");
        }
    }

    @Override
    public AnalysisSource getSource() {
        return AnalysisSource.VIRUSTOTAL;
    }

    @Override
    public boolean isEnabled() {
        return properties.enabled();
    }

    @Override
    public ThreatIntelligenceSubmission submitUrl(String url) {
        ensureEnabled();
        if (url == null || url.isBlank()) {
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.BAD_REQUEST,
                    "URL must not be blank."
            );
        }
        VirusTotalUrlSubmissionResponse response = client.submitUrl(url);
        return mapper.toSubmission(response);
    }

    @Override
    public ThreatIntelligenceResult getAnalysis(String providerAnalysisId) {
        ensureEnabled();
        if (providerAnalysisId == null || providerAnalysisId.isBlank()) {
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.BAD_REQUEST,
                    "Provider analysis identifier must not be blank."
            );
        }
        VirusTotalAnalysisResponse response = client.getAnalysis(providerAnalysisId);
        return mapper.toAnalysisResult(response);
    }

    @Override
    public Optional<ThreatIntelligenceResult> getUrlReport(String url) {
        ensureEnabled();
        String encodedUrlId = mapper.encodeUrlId(url);
        return client.getUrlReport(encodedUrlId)
                .map(mapper::toUrlReportResult);
    }

    private void ensureEnabled() {
        if (!isEnabled()) {
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.PROVIDER_DISABLED,
                    "VirusTotal threat intelligence provider is currently disabled."
            );
        }
    }
}
