package com.phishbust.integration.threatintel;

import com.phishbust.common.enums.AnalysisSource;
import java.util.Optional;

/**
 * Provider-agnostic port for external threat intelligence integrations (e.g., VirusTotal).
 * Separates asynchronous URL submission, analysis retrieval, and existing URL report lookup
 * so business logic remains decoupled from vendor-specific APIs.
 */
public interface ThreatIntelligenceProvider {

    /**
     * Returns the canonical {@link AnalysisSource} identifier for this provider.
     *
     * @return the analysis source representing this provider
     */
    AnalysisSource getSource();

    /**
     * Indicates whether this provider is currently enabled and configured for use.
     *
     * @return {@code true} if the provider is enabled, {@code false} otherwise
     */
    boolean isEnabled();

    /**
     * Submits a URL to the external provider for asynchronous analysis.
     *
     * @param url the normalized URL to submit
     * @return submission metadata containing the provider's analysis identifier
     * @throws ThreatIntelligenceException if submission fails or the provider is unavailable
     */
    ThreatIntelligenceSubmission submitUrl(String url);

    /**
     * Retrieves the current status and statistics of a previously submitted analysis.
     *
     * @param providerAnalysisId the provider-assigned analysis identifier
     * @return current analysis state (may be {@code PENDING}, {@code ANALYZING}, or {@code COMPLETED})
     * @throws ThreatIntelligenceException if retrieval fails or the response is malformed
     */
    ThreatIntelligenceResult getAnalysis(String providerAnalysisId);

    /**
     * Looks up an existing URL report from the provider without triggering a new scan.
     *
     * @param url the normalized URL to look up
     * @return the existing report if known to the provider, or {@link Optional#empty()} if not found
     * @throws ThreatIntelligenceException if the lookup fails for reasons other than not found
     */
    Optional<ThreatIntelligenceResult> getUrlReport(String url);
}
