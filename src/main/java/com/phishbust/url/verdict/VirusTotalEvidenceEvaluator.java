package com.phishbust.url.verdict;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.common.enums.AnalysisStatus;
import com.phishbust.config.VerdictPolicyProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.DetectionStats;
import java.time.Instant;
import org.springframework.stereotype.Component;

/**
 * Evaluates VirusTotal analysis status, detection statistics, completeness, and freshness into a
 * provider-independent {@link EvidenceItem}.
 */
@Component
public class VirusTotalEvidenceEvaluator {

    public static final String EVIDENCE_TYPE = "THREAT_INTELLIGENCE";

    private static final String ZERO_DETECTION_LIMITATION =
            "Zero detections from a single threat intelligence provider do not guarantee absence of zero-day or targeted phishing.";

    private final VerdictPolicyProperties properties;

    public VirusTotalEvidenceEvaluator(VerdictPolicyProperties properties) {
        this.properties = properties;
    }

    public EvidenceItem evaluate(
            AnalysisStatus status,
            DetectionStats stats,
            Instant analyzedAt,
            Instant evaluatedAt
    ) {
        if (status == null) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.UNAVAILABLE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    null,
                    "VirusTotal threat intelligence evidence is unavailable.",
                    "Missing threat intelligence cannot be treated as proof of safety."
            );
        }

        if (status == AnalysisStatus.PENDING || status == AnalysisStatus.ANALYZING) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.PENDING,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    null,
                    "VirusTotal analysis is currently in progress.",
                    "Incomplete external threat intelligence cannot establish safety."
            );
        }

        if (status == AnalysisStatus.FAILED) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.FAILED,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    analyzedAt,
                    "VirusTotal analysis failed or was rate-limited.",
                    "Provider failure is never equivalent to a clean result."
            );
        }

        // COMPLETED
        if (stats == null || stats.totalEngines() <= 0) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.INCOMPLETE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    analyzedAt,
                    "VirusTotal analysis completed without valid engine detection statistics.",
                    "Incomplete detection statistics cannot establish safety."
            );
        }

        boolean isTimestampMissing = analyzedAt == null;
        boolean isStale = !isTimestampMissing
                && analyzedAt.plus(properties.evidenceMaxAge()).isBefore(evaluatedAt);
        EvidenceAvailability completedAvailability = isTimestampMissing
                ? EvidenceAvailability.INCOMPLETE
                : (isStale ? EvidenceAvailability.STALE : EvidenceAvailability.AVAILABLE);

        if (stats.maliciousCount() > 0) {
            SignalSeverity severity = stats.maliciousCount() >= properties.criticalMaliciousThreshold()
                    ? SignalSeverity.CRITICAL
                    : SignalSeverity.HIGH;
            String suffix = isTimestampMissing
                    ? " (analysis timestamp is missing, but positive malicious evidence remains significant)."
                    : (isStale ? " (report is stale, but positive malicious evidence remains significant)." : ".");
            String explanation = "VirusTotal reported " + stats.maliciousCount()
                    + " malicious detection(s) out of " + stats.totalEngines() + " security engines" + suffix;
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    completedAvailability,
                    EvidenceAssessment.MALICIOUS,
                    severity,
                    analyzedAt,
                    explanation,
                    "Individual antivirus engine reliability varies; strong multi-engine consensus indicates higher confidence."
            );
        }

        if (stats.suspiciousCount() > 0) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    completedAvailability,
                    EvidenceAssessment.SUSPICIOUS,
                    SignalSeverity.MEDIUM,
                    analyzedAt,
                    "VirusTotal reported " + stats.suspiciousCount() + " suspicious detection(s) and 0 malicious detections out of "
                            + stats.totalEngines() + " security engines.",
                    "Suspicious detections indicate warning signs without definitive malicious consensus."
            );
        }

        // Zero malicious and zero suspicious detections: freshness MUST be verified before CLEAN/SAFE
        if (isTimestampMissing) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.INCOMPLETE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    null,
                    "VirusTotal report has zero detections, but its analysis timestamp is missing so evidence freshness cannot be verified.",
                    "Evidence with a missing analysis timestamp cannot establish freshness or qualify for a SAFE decision."
            );
        }

        if (isStale) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.STALE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    analyzedAt,
                    "VirusTotal report has zero detections but exceeds the maximum evidence freshness window.",
                    "Stale clean reports cannot support a high-confidence SAFE decision."
            );
        }

        if (stats.totalEngines() < properties.minEnginesForSafe() || stats.harmlessCount() <= 0) {
            return new EvidenceItem(
                    AnalysisSource.VIRUSTOTAL,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.INCOMPLETE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    analyzedAt,
                    "VirusTotal reported 0 detections, but engine coverage (" + stats.totalEngines()
                            + " engines, " + stats.harmlessCount() + " harmless) is below the minimum required for SAFE eligibility.",
                    ZERO_DETECTION_LIMITATION
            );
        }

        return new EvidenceItem(
                AnalysisSource.VIRUSTOTAL,
                EVIDENCE_TYPE,
                EvidenceAvailability.AVAILABLE,
                EvidenceAssessment.CLEAN,
                SignalSeverity.INFO,
                analyzedAt,
                "VirusTotal reported 0 malicious and 0 suspicious detections across " + stats.totalEngines()
                        + " engines (" + stats.harmlessCount() + " harmless).",
                ZERO_DETECTION_LIMITATION
        );
    }
}
