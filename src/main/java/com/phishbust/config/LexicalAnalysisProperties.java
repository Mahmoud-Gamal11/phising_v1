package com.phishbust.config;

import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Min;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration properties for the stateless Lexical URL Analysis Engine.
 * All detection thresholds and keyword lists are externalized and validated at startup.
 */
@Validated
@ConfigurationProperties(prefix = "phishbust.url-analysis.lexical")
public record LexicalAnalysisProperties(
        boolean enabled,
        @Min(1) int suspiciousUrlLengthThreshold,
        @Min(1) int maxSubdomainCount,
        @Min(1) int suspiciousHostnameLengthThreshold,
        @Min(1) int maxHostnameHyphens,
        @Min(1) int maxPercentEncodedTokens,
        @DecimalMin("0.01") @DecimalMax("1.0") double maxPercentEncodedRatio,
        List<String> suspiciousKeywords,
        List<String> multiPartPublicSuffixes
) {

    public static final List<String> DEFAULT_KEYWORDS = List.of(
            "login", "signin", "verify", "verification", "account", "password",
            "credential", "update", "security", "suspend", "locked", "confirm",
            "billing", "payment", "wallet", "bank", "reset", "unlock", "auth",
            "webscr", "invoice"
    );

    public static final List<String> DEFAULT_MULTI_PART_PUBLIC_SUFFIXES = List.of(
            "co.uk", "org.uk", "gov.uk", "ac.uk",
            "com.au", "net.au", "org.au",
            "co.jp", "ne.jp", "or.jp",
            "com.br", "com.cn", "co.in",
            "com.eg", "edu.eg", "gov.eg",
            "com.sa", "co.nz", "co.za",
            "com.tr", "com.mx", "com.ar", "co.kr"
    );

    public LexicalAnalysisProperties {
        suspiciousKeywords = suspiciousKeywords == null || suspiciousKeywords.isEmpty()
                ? DEFAULT_KEYWORDS
                : List.copyOf(suspiciousKeywords);
        multiPartPublicSuffixes = multiPartPublicSuffixes == null || multiPartPublicSuffixes.isEmpty()
                ? DEFAULT_MULTI_PART_PUBLIC_SUFFIXES
                : List.copyOf(multiPartPublicSuffixes);
    }

    public static LexicalAnalysisProperties defaults() {
        return new LexicalAnalysisProperties(
                true,
                100,
                3,
                50,
                3,
                5,
                0.15,
                DEFAULT_KEYWORDS,
                DEFAULT_MULTI_PART_PUBLIC_SUFFIXES
        );
    }
}
