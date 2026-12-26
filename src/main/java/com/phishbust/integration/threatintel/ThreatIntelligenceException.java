package com.phishbust.integration.threatintel;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.exception.PhishBustException;

/**
 * Safe, provider-agnostic exception raised when a threat intelligence operation fails.
 * Messages must never expose API keys, raw provider error payloads, or sensitive URL parameters.
 */
public class ThreatIntelligenceException extends PhishBustException {

    private final AnalysisSource source;
    private final ThreatIntelligenceErrorCode errorCode;

    public ThreatIntelligenceException(
            AnalysisSource source,
            ThreatIntelligenceErrorCode errorCode,
            String message
    ) {
        super(errorCode.getHttpStatus(), errorCode.name(), message);
        this.source = source;
        this.errorCode = errorCode;
    }

    public ThreatIntelligenceException(
            AnalysisSource source,
            ThreatIntelligenceErrorCode errorCode,
            String message,
            Throwable cause
    ) {
        super(errorCode.getHttpStatus(), errorCode.name(), message, cause);
        this.source = source;
        this.errorCode = errorCode;
    }

    public AnalysisSource getSource() {
        return source;
    }

    public ThreatIntelligenceErrorCode getErrorCode() {
        return errorCode;
    }

    public boolean isRetryable() {
        return errorCode.isRetryable();
    }
}
