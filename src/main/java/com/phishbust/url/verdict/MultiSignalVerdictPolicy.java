package com.phishbust.url.verdict;

import com.phishbust.common.enums.DecisionStatus;
import com.phishbust.common.enums.RiskLevel;
import com.phishbust.config.VerdictPolicyProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.VerdictEvaluation;
import com.phishbust.url.service.VerdictPolicy;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.annotation.Primary;
import org.springframework.stereotype.Component;

/**
 * Explainable, rule-based Phase 5 {@link VerdictPolicy} ({@value #POLICY_VERSION}).
 *
 * <p>Combines VirusTotal evidence, lexical evidence, and any future provider {@link EvidenceItem}
 * contributions (such as Phase 6 AI/ML) using explicit, non-arbitrary decision rules:
 * <ol>
 *   <li>Positive malicious evidence → {@link DecisionStatus#DANGEROUS} ({@code HIGH} or {@code CRITICAL}).</li>
 *   <li>Pending primary threat intelligence → in-progress ({@code null}) unless a high-severity
 *       local structural indicator justifies an immediate {@link DecisionStatus#SUSPICIOUS} warning.</li>
 *   <li>Conflicting evidence (clean threat intel vs. suspicious lexical/additional evidence) →
 *       {@link DecisionStatus#SUSPICIOUS} ({@code MEDIUM} or {@code HIGH}).</li>
 *   <li>Suspicious evidence from any source → {@link DecisionStatus#SUSPICIOUS} ({@code MEDIUM} or {@code HIGH}).</li>
 *   <li>High-confidence {@link DecisionStatus#SAFE} ({@code LOW}) ONLY when all strict criteria hold
 *       (fresh complete clean threat intel, enabled clean/INFO-only lexical analysis, no conflicting
 *       or missing additional evidence, and {@code allowSafeClassification=true}).</li>
 *   <li>Conservative fallback → {@link DecisionStatus#COULD_NOT_VERIFY} ({@code UNKNOWN}).</li>
 * </ol>
 */
@Component
@Primary
public class MultiSignalVerdictPolicy implements VerdictPolicy {

    public static final String POLICY_VERSION = "v2-multi-signal";

    private final VirusTotalEvidenceEvaluator virusTotalEvaluator;
    private final LexicalEvidenceEvaluator lexicalEvaluator;
    private final VerdictPolicyProperties properties;

    public MultiSignalVerdictPolicy(
            VirusTotalEvidenceEvaluator virusTotalEvaluator,
            LexicalEvidenceEvaluator lexicalEvaluator,
            VerdictPolicyProperties properties
    ) {
        this.virusTotalEvaluator = virusTotalEvaluator;
        this.lexicalEvaluator = lexicalEvaluator;
        this.properties = properties;
    }

    @Override
    public String policyVersion() {
        return POLICY_VERSION;
    }

    @Override
    public VerdictEvaluation evaluate(VerdictEvidenceContext context) {
        EvidenceItem vtEvidence = virusTotalEvaluator.evaluate(
                context.analysisStatus(),
                context.detectionStats(),
                context.providerAnalyzedAt(),
                context.evaluatedAt()
        );
        EvidenceItem lexicalEvidence = lexicalEvaluator.evaluate(
                context.lexicalSignals(),
                context.lexicalAnalysisEnabled(),
                context.evaluatedAt()
        );

        List<EvidenceItem> allEvidence = new ArrayList<>();
        allEvidence.add(vtEvidence);
        allEvidence.add(lexicalEvidence);
        allEvidence.addAll(context.additionalEvidence());

        // Rule 1: Positive malicious evidence never overridden by weak/absent lexical signals
        if (hasMaliciousEvidence(allEvidence)) {
            return buildDangerousVerdict(vtEvidence, lexicalEvidence, allEvidence, context);
        }

        // Rule 2: Pending threat intelligence — never issue SAFE from incomplete evidence
        if (vtEvidence.availability() == EvidenceAvailability.PENDING) {
            return buildPendingVerdict(vtEvidence, lexicalEvidence, allEvidence, context);
        }

        // Rule 3: Conflicting evidence (clean threat intel vs. suspicious lexical/additional evidence)
        if (vtEvidence.assessment() == EvidenceAssessment.CLEAN && hasNonVtSuspiciousEvidence(lexicalEvidence, context)) {
            return buildConflictingSuspiciousVerdict(vtEvidence, lexicalEvidence, allEvidence, context);
        }

        // Rule 4: Suspicious evidence from threat intel or available local/additional sources
        if (hasSuspiciousEvidence(allEvidence)) {
            return buildSuspiciousVerdict(vtEvidence, lexicalEvidence, allEvidence, context);
        }

        // Rule 5: High-confidence SAFE requires ALL strict evidence conditions
        if (isEligibleForSafe(vtEvidence, lexicalEvidence, context)) {
            return buildSafeVerdict(vtEvidence, lexicalEvidence, allEvidence, context);
        }

        // Rule 6: Conservative fallback — insufficient, stale, failed, or weak-indicator evidence
        return buildCouldNotVerifyVerdict(vtEvidence, lexicalEvidence, allEvidence, context);
    }

    private VerdictEvaluation buildDangerousVerdict(
            EvidenceItem vtEvidence,
            EvidenceItem lexicalEvidence,
            List<EvidenceItem> allEvidence,
            VerdictEvidenceContext context
    ) {
        List<String> reasons = new ArrayList<>();
        boolean isCritical = false;

        for (EvidenceItem item : allEvidence) {
            if (item.assessment() == EvidenceAssessment.MALICIOUS) {
                reasons.add(item.explanation());
                if (item.severity() == SignalSeverity.CRITICAL) {
                    isCritical = true;
                }
            }
        }

        if (lexicalEvidence.assessment() == EvidenceAssessment.SUSPICIOUS) {
            reasons.add(lexicalEvidence.explanation());
            if (lexicalEvidence.severity() == SignalSeverity.HIGH && vtEvidence.assessment() == EvidenceAssessment.MALICIOUS) {
                isCritical = true;
            }
        }

        RiskLevel risk = isCritical ? RiskLevel.CRITICAL : RiskLevel.HIGH;
        String summary = isCritical
                ? "Strong malicious evidence indicates this URL is critically dangerous."
                : "Credible threat intelligence flagged this URL as malicious.";

        return new VerdictEvaluation(
                DecisionStatus.DANGEROUS,
                risk,
                summary,
                reasons,
                allEvidence,
                POLICY_VERSION,
                context.evaluatedAt()
        );
    }

    private VerdictEvaluation buildPendingVerdict(
            EvidenceItem vtEvidence,
            EvidenceItem lexicalEvidence,
            List<EvidenceItem> allEvidence,
            VerdictEvidenceContext context
    ) {
        List<String> reasons = new ArrayList<>();
        reasons.add(vtEvidence.explanation());

        // If high-severity structural danger is already visible locally, warn as SUSPICIOUS immediately
        if (lexicalEvidence.assessment() == EvidenceAssessment.SUSPICIOUS
                && lexicalEvidence.severity() == SignalSeverity.HIGH) {
            reasons.add(lexicalEvidence.explanation());
            return new VerdictEvaluation(
                    DecisionStatus.SUSPICIOUS,
                    RiskLevel.HIGH,
                    "External threat intelligence is still pending, but high-severity lexical indicators were detected.",
                    reasons,
                    allEvidence,
                    POLICY_VERSION,
                    context.evaluatedAt()
            );
        }

        if (lexicalEvidence.assessment() == EvidenceAssessment.SUSPICIOUS) {
            reasons.add(lexicalEvidence.explanation());
        }

        return new VerdictEvaluation(
                null,
                null,
                "Threat intelligence analysis is still in progress; final verdict is not yet available.",
                reasons,
                allEvidence,
                POLICY_VERSION,
                context.evaluatedAt()
        );
    }

    private VerdictEvaluation buildConflictingSuspiciousVerdict(
            EvidenceItem vtEvidence,
            EvidenceItem lexicalEvidence,
            List<EvidenceItem> allEvidence,
            VerdictEvidenceContext context
    ) {
        List<String> reasons = new ArrayList<>();
        reasons.add("Conflicting evidence: threat intelligence reported no detections, but other analysis detected suspicious indicators.");
        reasons.add(vtEvidence.explanation());
        for (EvidenceItem item : allEvidence) {
            if (item != vtEvidence && item.assessment() == EvidenceAssessment.SUSPICIOUS) {
                reasons.add(item.explanation());
            }
        }

        boolean hasHigh = allEvidence.stream()
                .anyMatch(item -> item.assessment() == EvidenceAssessment.SUSPICIOUS
                        && (item.severity() == SignalSeverity.HIGH || item.severity() == SignalSeverity.CRITICAL));
        RiskLevel risk = hasHigh ? RiskLevel.HIGH : RiskLevel.MEDIUM;

        return new VerdictEvaluation(
                DecisionStatus.SUSPICIOUS,
                risk,
                "Conflicting security evidence detected; treating URL conservatively as suspicious.",
                reasons,
                allEvidence,
                POLICY_VERSION,
                context.evaluatedAt()
        );
    }

    private VerdictEvaluation buildSuspiciousVerdict(
            EvidenceItem vtEvidence,
            EvidenceItem lexicalEvidence,
            List<EvidenceItem> allEvidence,
            VerdictEvidenceContext context
    ) {
        List<String> reasons = new ArrayList<>();
        long suspiciousSources = 0;
        boolean hasHigh = false;

        for (EvidenceItem item : allEvidence) {
            if (item.assessment() == EvidenceAssessment.SUSPICIOUS) {
                suspiciousSources++;
                reasons.add(item.explanation());
                if (item.severity() == SignalSeverity.HIGH || item.severity() == SignalSeverity.CRITICAL) {
                    hasHigh = true;
                }
            }
        }

        if (vtEvidence.availability() != EvidenceAvailability.AVAILABLE) {
            reasons.add(vtEvidence.explanation());
        }

        RiskLevel risk = (hasHigh || suspiciousSources >= 2) ? RiskLevel.HIGH : RiskLevel.MEDIUM;
        String summary = vtEvidence.availability() == EvidenceAvailability.AVAILABLE
                ? "Suspicious indicators were detected across available security evidence."
                : "External threat intelligence was unavailable or incomplete, and local analysis detected suspicious indicators.";

        return new VerdictEvaluation(
                DecisionStatus.SUSPICIOUS,
                risk,
                summary,
                reasons,
                allEvidence,
                POLICY_VERSION,
                context.evaluatedAt()
        );
    }

    private boolean isEligibleForSafe(
            EvidenceItem vtEvidence,
            EvidenceItem lexicalEvidence,
            VerdictEvidenceContext context
    ) {
        if (!properties.allowSafeClassification()) {
            return false;
        }
        if (vtEvidence.availability() != EvidenceAvailability.AVAILABLE
                || vtEvidence.assessment() != EvidenceAssessment.CLEAN) {
            return false;
        }
        // Require lexical analysis to be enabled and free of any LOW/MEDIUM/HIGH/CRITICAL indicators
        if (lexicalEvidence.availability() != EvidenceAvailability.AVAILABLE
                || lexicalEvidence.assessment() != EvidenceAssessment.NEUTRAL
                || (lexicalEvidence.severity() != null && lexicalEvidence.severity() != SignalSeverity.INFO)) {
            return false;
        }
        // Require any additional evidence sources (e.g. future AI/ML) to be available and non-adverse
        for (EvidenceItem extra : context.additionalEvidence()) {
            if (extra.availability() != EvidenceAvailability.AVAILABLE) {
                return false;
            }
            if (extra.assessment() != EvidenceAssessment.CLEAN && extra.assessment() != EvidenceAssessment.NEUTRAL) {
                return false;
            }
        }
        return true;
    }

    private VerdictEvaluation buildSafeVerdict(
            EvidenceItem vtEvidence,
            EvidenceItem lexicalEvidence,
            List<EvidenceItem> allEvidence,
            VerdictEvidenceContext context
    ) {
        List<String> reasons = List.of(
                vtEvidence.explanation(),
                lexicalEvidence.explanation(),
                "All required evidence sources are fresh, complete, and free of suspicious indicators."
        );
        return new VerdictEvaluation(
                DecisionStatus.SAFE,
                RiskLevel.LOW,
                "Fresh threat intelligence and lexical analysis found no malicious or suspicious indicators.",
                reasons,
                allEvidence,
                POLICY_VERSION,
                context.evaluatedAt()
        );
    }

    private VerdictEvaluation buildCouldNotVerifyVerdict(
            EvidenceItem vtEvidence,
            EvidenceItem lexicalEvidence,
            List<EvidenceItem> allEvidence,
            VerdictEvidenceContext context
    ) {
        List<String> reasons = new ArrayList<>();
        if (!properties.allowSafeClassification()) {
            reasons.add("SAFE classification is disabled by policy configuration.");
        }
        if (vtEvidence.availability() != EvidenceAvailability.AVAILABLE) {
            reasons.add(vtEvidence.explanation());
        } else if (vtEvidence.assessment() == EvidenceAssessment.CLEAN) {
            reasons.add(vtEvidence.explanation());
        }
        if (lexicalEvidence.availability() != EvidenceAvailability.AVAILABLE
                || (lexicalEvidence.severity() != null && lexicalEvidence.severity() != SignalSeverity.INFO)) {
            reasons.add(lexicalEvidence.explanation());
        }
        for (EvidenceItem extra : context.additionalEvidence()) {
            if (extra.availability() != EvidenceAvailability.AVAILABLE
                    || extra.assessment() == EvidenceAssessment.INDETERMINATE) {
                reasons.add(extra.explanation());
            }
        }
        if (reasons.isEmpty()) {
            reasons.add("Available evidence does not meet the minimum requirements for a SAFE verdict.");
        }

        return new VerdictEvaluation(
                DecisionStatus.COULD_NOT_VERIFY,
                RiskLevel.UNKNOWN,
                "Insufficient verified evidence to classify this URL as safe.",
                reasons,
                allEvidence,
                POLICY_VERSION,
                context.evaluatedAt()
        );
    }

    private boolean hasMaliciousEvidence(List<EvidenceItem> items) {
        return items.stream().anyMatch(item -> item.assessment() == EvidenceAssessment.MALICIOUS);
    }

    private boolean hasSuspiciousEvidence(List<EvidenceItem> items) {
        return items.stream().anyMatch(item -> item.assessment() == EvidenceAssessment.SUSPICIOUS);
    }

    private boolean hasNonVtSuspiciousEvidence(EvidenceItem lexicalEvidence, VerdictEvidenceContext context) {
        if (lexicalEvidence.assessment() == EvidenceAssessment.SUSPICIOUS) {
            return true;
        }
        return context.additionalEvidence().stream()
                .anyMatch(item -> item.assessment() == EvidenceAssessment.SUSPICIOUS);
    }
}
