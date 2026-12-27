package com.phishbust.integration.ai;

import com.phishbust.config.AiIntegrationProperties;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.verdict.EvidenceItem;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Coordinates AI/ML evidence collection for the URL analysis workflow.
 *
 * <p>Resilience and privacy guarantees:
 * <ul>
 *   <li>Returns {@link Optional#empty()} when AI integration is disabled so existing Phase 5
 *       behavior is completely unchanged.</li>
 *   <li>Catches all provider failures and translates them into safe {@link EvidenceItem} records
 *       so AI outages never break VirusTotal or lexical analysis.</li>
 *   <li>Never logs raw URLs, query parameters, credentials, or external payloads.</li>
 * </ul>
 */
@Service
public class AiAnalysisService {

    private static final Logger log = LoggerFactory.getLogger(AiAnalysisService.class);

    private final AiIntegrationProperties properties;
    private final AiAnalysisProvider provider;
    private final AiEvidenceMapper evidenceMapper;

    public AiAnalysisService(
            AiIntegrationProperties properties,
            AiAnalysisProvider provider,
            AiEvidenceMapper evidenceMapper
    ) {
        this.properties = properties;
        this.provider = provider;
        this.evidenceMapper = evidenceMapper;
    }

    /**
     * Collects AI/ML evidence for the given normalized URL if AI integration is enabled.
     *
     * @param normalizedUrl validated and normalized URL
     * @param urlHash SHA-256 hex digest of the normalized URL
     * @param lexicalSignals lexical signals already extracted for this URL
     * @return {@link Optional#empty()} when AI integration is disabled; otherwise a mapped
     *         {@link EvidenceItem} representing either available AI evidence or an explicit failure state
     */
    public Optional<EvidenceItem> evaluateUrl(
            String normalizedUrl,
            String urlHash,
            List<SecuritySignal> lexicalSignals
    ) {
        if (!properties.enabled()) {
            return Optional.empty();
        }

        Instant now = Instant.now();
        if (!provider.isEnabled()) {
            log.debug("AI integration is enabled in config but no active AI provider is available for urlHash {}", urlHash);
            return Optional.of(evidenceMapper.mapFailure(AiErrorCode.PROVIDER_UNAVAILABLE, now));
        }

        try {
            AiAnalysisRequest request = new AiAnalysisRequest(normalizedUrl, urlHash, lexicalSignals);
            AiAnalysisResult result = provider.analyze(request);
            return Optional.of(evidenceMapper.mapResult(result, now));
        } catch (AiIntegrationException ex) {
            log.warn("AI analysis failed with code {} for urlHash {}", ex.getErrorCode(), urlHash);
            return Optional.of(evidenceMapper.mapFailure(ex.getErrorCode(), now));
        } catch (RuntimeException ex) {
            log.warn("Unexpected AI provider failure ({}) for urlHash {}", ex.getClass().getSimpleName(), urlHash);
            return Optional.of(evidenceMapper.mapFailure(AiErrorCode.UNEXPECTED_ERROR, now));
        }
    }
}
