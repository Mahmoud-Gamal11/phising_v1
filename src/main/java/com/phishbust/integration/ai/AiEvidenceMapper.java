package com.phishbust.integration.ai;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.AiIntegrationProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.verdict.EvidenceAssessment;
import com.phishbust.url.verdict.EvidenceAvailability;
import com.phishbust.url.verdict.EvidenceItem;
import java.time.Instant;
import org.springframework.stereotype.Component;

/**
 * Validates normalized {@link AiAnalysisResult} outputs and {@link AiErrorCode} failures and
 * translates them into provider-independent {@link EvidenceItem} records for
 * {@link com.phishbust.url.verdict.VerdictEvidenceContext#additionalEvidence()}.
 *
 * <p>Safety invariants:
 * <ul>
 *   <li>Missing predictions, invalid scores, unsupported model versions, and failures are NEVER
 *       mapped to {@link EvidenceAssessment#CLEAN} or {@link EvidenceAssessment#MALICIOUS}.</li>
 *   <li>Uncalibrated model scores are never treated as guaranteed probabilities.</li>
 *   <li>No arbitrary confidence thresholds are invented.</li>
 * </ul>
 */
@Component
public class AiEvidenceMapper {

    public static final String EVIDENCE_TYPE = "AI_CLASSIFICATION";

    private static final String UNCALIBRATED_LIMITATION =
            "AI model score is not confirmed as a calibrated probability and cannot alone establish safety.";

    private final AiIntegrationProperties properties;

    public AiEvidenceMapper(AiIntegrationProperties properties) {
        this.properties = properties;
    }

    public EvidenceItem mapResult(AiAnalysisResult result, Instant evaluatedAt) {
        if (result == null || result.label() == null || result.label() == AiPredictionLabel.UNKNOWN) {
            return mapFailure(AiErrorCode.MISSING_PREDICTION, evaluatedAt);
        }

        if (result.score() != null) {
            double score = result.score();
            if (Double.isNaN(score) || Double.isInfinite(score) || score < 0.0 || score > 1.0) {
                return mapFailure(AiErrorCode.INVALID_CONFIDENCE, evaluatedAt);
            }
        }

        if (result.modelVersion() == null || result.modelVersion().isBlank()) {
            return mapFailure(AiErrorCode.UNSUPPORTED_MODEL_VERSION, evaluatedAt);
        }

        String expectedVersion = properties.expectedModelVersion();
        if (expectedVersion != null && !expectedVersion.isBlank()
                && !expectedVersion.trim().equals(result.modelVersion().trim())) {
            return mapFailure(AiErrorCode.UNSUPPORTED_MODEL_VERSION, evaluatedAt);
        }

        Instant observedAt = result.analyzedAt();
        if (observedAt == null) {
            return new EvidenceItem(
                    AnalysisSource.AI_MODEL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.INCOMPLETE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    null,
                    "AI model returned a prediction without an analysis timestamp; freshness cannot be verified.",
                    "Evidence missing an observation timestamp cannot qualify as verified clean evidence."
            );
        }

        String versionTag = "AI model (" + result.modelVersion().trim() + ")";
        String limitation = result.calibratedProbability()
                ? "AI classification is probabilistic evidence and must be weighed alongside threat intelligence and lexical signals."
                : UNCALIBRATED_LIMITATION;

        return switch (result.label()) {
            case MALICIOUS -> new EvidenceItem(
                    AnalysisSource.AI_MODEL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.AVAILABLE,
                    EvidenceAssessment.MALICIOUS,
                    SignalSeverity.HIGH,
                    observedAt,
                    versionTag + " classified the URL as malicious.",
                    limitation
            );
            case SUSPICIOUS -> new EvidenceItem(
                    AnalysisSource.AI_MODEL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.AVAILABLE,
                    EvidenceAssessment.SUSPICIOUS,
                    SignalSeverity.MEDIUM,
                    observedAt,
                    versionTag + " classified the URL as suspicious.",
                    limitation
            );
            case BENIGN -> {
                boolean canRepresentClean = result.calibratedProbability()
                        || properties.allowUncalibratedCleanEvidence();
                EvidenceAssessment assessment = canRepresentClean
                        ? EvidenceAssessment.CLEAN
                        : EvidenceAssessment.NEUTRAL;
                String explanation = canRepresentClean
                        ? versionTag + " classified the URL as benign."
                        : versionTag + " returned an uncalibrated benign score (treated neutrally; cannot independently confirm safety).";
                yield new EvidenceItem(
                        AnalysisSource.AI_MODEL,
                        EVIDENCE_TYPE,
                        EvidenceAvailability.AVAILABLE,
                        assessment,
                        SignalSeverity.INFO,
                        observedAt,
                        explanation,
                        limitation
                );
            }
            case UNKNOWN -> mapFailure(AiErrorCode.MISSING_PREDICTION, evaluatedAt);
        };
    }

    public EvidenceItem mapFailure(AiErrorCode errorCode, Instant evaluatedAt) {
        AiErrorCode code = errorCode == null ? AiErrorCode.UNEXPECTED_ERROR : errorCode;
        return switch (code) {
            case DISABLED, PROVIDER_UNAVAILABLE -> new EvidenceItem(
                    AnalysisSource.AI_MODEL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.UNAVAILABLE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    evaluatedAt,
                    "AI/ML classification service is currently unavailable.",
                    "Unavailable AI evidence is never treated as clean or malicious."
            );
            case CONNECTION_TIMEOUT, RESPONSE_TIMEOUT, NETWORK_ERROR, HTTP_ERROR, UNEXPECTED_ERROR -> new EvidenceItem(
                    AnalysisSource.AI_MODEL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.FAILED,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    evaluatedAt,
                    "AI/ML classification request failed (" + code.name() + ").",
                    "Failed AI inference is never treated as clean or malicious."
            );
            case INVALID_RESPONSE, MISSING_PREDICTION, INVALID_CONFIDENCE, UNSUPPORTED_MODEL_VERSION -> new EvidenceItem(
                    AnalysisSource.AI_MODEL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.INCOMPLETE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    evaluatedAt,
                    "AI/ML provider returned an invalid or unsupported response (" + code.name() + ").",
                    "Invalid or unsupported AI model outputs cannot support a SAFE or DANGEROUS decision."
            );
        };
    }
}
