package com.phishbust.integration.ai;

/**
 * Replaceable provider abstraction for AI/ML URL classification.
 *
 * <p>Keeps the URL analysis workflow and verdict engine completely decoupled from the future
 * AI deployment protocol, framework, and wire DTO schema.
 */
public interface AiAnalysisProvider {

    /**
     * Indicates whether a concrete AI provider implementation is configured and ready.
     */
    boolean isEnabled();

    /**
     * Executes inference for the given internal request and returns a normalized result.
     *
     * @param request validated internal request (never contains credentials or third-party API keys)
     * @return normalized AI analysis result
     * @throws AiIntegrationException if the provider is unavailable, times out, or returns invalid data
     */
    AiAnalysisResult analyze(AiAnalysisRequest request);
}
