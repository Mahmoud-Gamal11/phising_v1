package com.phishbust.url.verdict;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.extractor.ExcessiveSubdomainsExtractor;
import com.phishbust.url.lexical.extractor.HostnameCharacteristicsExtractor;
import com.phishbust.url.lexical.extractor.IpAddressHostExtractor;
import com.phishbust.url.lexical.extractor.SuspiciousKeywordExtractor;
import com.phishbust.url.lexical.extractor.UrlAuthorityStructureExtractor;
import com.phishbust.url.lexical.extractor.UrlEncodingObfuscationExtractor;
import com.phishbust.url.lexical.extractor.UrlLengthExtractor;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Evaluates extracted lexical {@link SecuritySignal} objects into a single structured
 * {@link EvidenceItem}, grouping correlated signals into semantic categories so correlated
 * low-severity indicators (e.g., long hostname + long URL) are not double-counted as
 * independent proof of maliciousness.
 */
@Component
public class LexicalEvidenceEvaluator {

    public static final String EVIDENCE_TYPE = "LEXICAL_SIGNALS";

    private static final String LEXICAL_LIMITATION =
            "Lexical signals inspect URL structure only and cannot alone prove safety or confirm malicious intent.";

    public EvidenceItem evaluate(List<SecuritySignal> signals, boolean lexicalEnabled, Instant evaluatedAt) {
        if (!lexicalEnabled) {
            return new EvidenceItem(
                    AnalysisSource.LEXICAL_ANALYSIS,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.UNAVAILABLE,
                    EvidenceAssessment.INDETERMINATE,
                    null,
                    evaluatedAt,
                    "Lexical URL analysis is currently disabled.",
                    "Disabled lexical analysis cannot contribute structural corroboration."
            );
        }

        if (signals == null || signals.isEmpty()) {
            return new EvidenceItem(
                    AnalysisSource.LEXICAL_ANALYSIS,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.AVAILABLE,
                    EvidenceAssessment.NEUTRAL,
                    SignalSeverity.INFO,
                    evaluatedAt,
                    "Lexical analysis found no suspicious URL structure indicators.",
                    LEXICAL_LIMITATION
            );
        }

        boolean hasCriticalOrHigh = false;
        boolean hasMedium = false;
        Set<String> lowCategories = new LinkedHashSet<>();
        Set<String> distinctCategories = new LinkedHashSet<>();

        for (SecuritySignal signal : signals) {
            if (signal == null || signal.severity() == null) {
                continue;
            }
            String category = semanticCategory(signal.code());
            if (signal.severity() != SignalSeverity.INFO) {
                distinctCategories.add(category);
            }
            switch (signal.severity()) {
                case CRITICAL, HIGH -> hasCriticalOrHigh = true;
                case MEDIUM -> hasMedium = true;
                case LOW -> lowCategories.add(category);
                case INFO -> { /* contextual only */ }
            }
        }

        if (hasCriticalOrHigh) {
            return new EvidenceItem(
                    AnalysisSource.LEXICAL_ANALYSIS,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.AVAILABLE,
                    EvidenceAssessment.SUSPICIOUS,
                    SignalSeverity.HIGH,
                    evaluatedAt,
                    "Lexical analysis detected high-severity URL structure or obfuscation indicator(s).",
                    LEXICAL_LIMITATION
            );
        }

        if (hasMedium || lowCategories.size() >= 2) {
            String explanation = hasMedium
                    ? "Lexical analysis detected medium-severity suspicious URL indicator(s)."
                    : "Lexical analysis detected multiple independent low-severity suspicious URL categories ("
                            + distinctCategories.size() + ").";
            return new EvidenceItem(
                    AnalysisSource.LEXICAL_ANALYSIS,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.AVAILABLE,
                    EvidenceAssessment.SUSPICIOUS,
                    SignalSeverity.MEDIUM,
                    evaluatedAt,
                    explanation,
                    LEXICAL_LIMITATION
            );
        }

        if (lowCategories.size() == 1) {
            return new EvidenceItem(
                    AnalysisSource.LEXICAL_ANALYSIS,
                    EVIDENCE_TYPE,
                    EvidenceAvailability.AVAILABLE,
                    EvidenceAssessment.NEUTRAL,
                    SignalSeverity.LOW,
                    evaluatedAt,
                    "Lexical analysis detected a single weak contextual indicator, which alone is not proof of phishing.",
                    LEXICAL_LIMITATION
            );
        }

        // INFO-only signals (e.g., Punycode/IDN alone)
        return new EvidenceItem(
                AnalysisSource.LEXICAL_ANALYSIS,
                EVIDENCE_TYPE,
                EvidenceAvailability.AVAILABLE,
                EvidenceAssessment.NEUTRAL,
                SignalSeverity.INFO,
                evaluatedAt,
                "Lexical analysis detected informational indicator(s) only (not evidence of maliciousness).",
                LEXICAL_LIMITATION
        );
    }

    /**
     * Groups correlated lexical signal codes into semantic categories so correlated signals
     * (such as UNUSUAL_URL_LENGTH and UNUSUAL_HOSTNAME_LENGTH) are not double-counted.
     */
    static String semanticCategory(String signalCode) {
        if (signalCode == null) {
            return "OTHER";
        }
        return switch (signalCode) {
            case UrlLengthExtractor.SIGNAL_CODE,
                    HostnameCharacteristicsExtractor.UNUSUAL_HOSTNAME_LENGTH -> "LENGTH";
            case HostnameCharacteristicsExtractor.EXCESSIVE_HYPHENS,
                    ExcessiveSubdomainsExtractor.SIGNAL_CODE -> "HOSTNAME_COMPLEXITY";
            case HostnameCharacteristicsExtractor.PUNYCODE_HOSTNAME -> "IDN_INFO";
            case IpAddressHostExtractor.SIGNAL_CODE -> "IP_HOST";
            case SuspiciousKeywordExtractor.SIGNAL_CODE -> "KEYWORDS";
            case UrlEncodingObfuscationExtractor.EXCESSIVE_PERCENT_ENCODING,
                    UrlEncodingObfuscationExtractor.POSSIBLE_DOUBLE_ENCODING,
                    UrlEncodingObfuscationExtractor.ENCODED_CONTROL_CHARACTERS -> "OBFUSCATION";
            case UrlAuthorityStructureExtractor.URL_CONTAINS_USERINFO,
                    UrlAuthorityStructureExtractor.SUSPICIOUS_AUTHORITY_STRUCTURE -> "AUTHORITY";
            default -> signalCode;
        };
    }
}
