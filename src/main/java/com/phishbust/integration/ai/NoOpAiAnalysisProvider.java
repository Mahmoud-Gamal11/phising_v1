package com.phishbust.integration.ai;

import org.springframework.stereotype.Component;

/**
 * Default {@link AiAnalysisProvider} active when no concrete external AI adapter is configured.
 * Explicitly reports itself as disabled/unavailable and NEVER fabricates a prediction.
 *
 * <p>A future concrete AI adapter implementing {@link AiAnalysisProvider} can be marked
 * {@code @Primary} (or replace this bean) once the external AI team contract is finalized.
 */
@Component
public class NoOpAiAnalysisProvider implements AiAnalysisProvider {

    @Override
    public boolean isEnabled() {
        return false;
    }

    @Override
    public AiAnalysisResult analyze(AiAnalysisRequest request) {
        throw new AiIntegrationException(
                AiErrorCode.PROVIDER_UNAVAILABLE,
                "No concrete AI/ML provider adapter is configured for this deployment."
        );
    }
}
