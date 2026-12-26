package com.phishbust.url.service;

import com.phishbust.url.domain.model.UrlAnalysisResult;
import java.util.UUID;

/**
 * Public application service contract for URL phishing analysis operations.
 * Implementations will orchestrate URL normalization, cache lookup, threat intelligence
 * queries, and risk aggregation in subsequent implementation phases.
 */
public interface UrlAnalysisService {

    /**
     * Initiates or retrieves an analysis for the given URL.
     *
     * @param url the raw URL submitted by the client
     * @return the resulting analysis state or cached verdict
     */
    UrlAnalysisResult analyzeUrl(String url);

    /**
     * Retrieves an existing analysis result by its unique identifier.
     *
     * @param analysisId unique identifier of the analysis record
     * @return the matching analysis result
     */
    UrlAnalysisResult getAnalysisById(UUID analysisId);
}
