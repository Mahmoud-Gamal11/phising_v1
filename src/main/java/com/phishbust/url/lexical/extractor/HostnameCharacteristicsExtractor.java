package com.phishbust.url.lexical.extractor;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.LexicalSignalExtractor;
import com.phishbust.url.lexical.ParsedUrl;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Inspects domain hostname characteristics: unusual hostname length, excessive hyphens
 * (excluding {@code xn--} Punycode prefixes), and informational Punycode/IDN usage.
 */
@Component
public class HostnameCharacteristicsExtractor implements LexicalSignalExtractor {

    public static final String UNUSUAL_HOSTNAME_LENGTH = "UNUSUAL_HOSTNAME_LENGTH";
    public static final String EXCESSIVE_HYPHENS = "EXCESSIVE_HYPHENS";
    public static final String PUNYCODE_HOSTNAME = "PUNYCODE_HOSTNAME";

    private final LexicalAnalysisProperties properties;

    public HostnameCharacteristicsExtractor(LexicalAnalysisProperties properties) {
        this.properties = properties;
    }

    @Override
    public int order() {
        return 60;
    }

    @Override
    public List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt) {
        String host = parsedUrl.host();
        if (parsedUrl.ipv6Literal() || IpAddressHostExtractor.isIpv4Literal(host)) {
            return List.of();
        }

        List<SecuritySignal> signals = new ArrayList<>();

        int lengthThreshold = properties.suspiciousHostnameLengthThreshold();
        if (host.length() > lengthThreshold) {
            signals.add(new SecuritySignal(
                    UNUSUAL_HOSTNAME_LENGTH,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.LOW,
                    "Hostname length (" + host.length() + " characters) exceeds the configured threshold of "
                            + lengthThreshold + " characters.",
                    detectedAt
            ));
        }

        String[] labels = host.split("\\.");
        boolean hasPunycode = false;
        int nonPrefixHyphens = 0;

        for (String label : labels) {
            String inspectedLabel = label;
            if (label.startsWith("xn--")) {
                hasPunycode = true;
                inspectedLabel = label.substring(4);
            }
            for (int i = 0; i < inspectedLabel.length(); i++) {
                if (inspectedLabel.charAt(i) == '-') {
                    nonPrefixHyphens++;
                }
            }
        }

        int hyphenThreshold = properties.maxHostnameHyphens();
        if (nonPrefixHyphens > hyphenThreshold) {
            signals.add(new SecuritySignal(
                    EXCESSIVE_HYPHENS,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.LOW,
                    "Hostname contains " + nonPrefixHyphens + " hyphens, exceeding the configured threshold of "
                            + hyphenThreshold + ".",
                    detectedAt
            ));
        }

        if (hasPunycode) {
            signals.add(new SecuritySignal(
                    PUNYCODE_HOSTNAME,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.INFO,
                    "Hostname uses internationalized domain name (IDN/Punycode) encoding; informational indicator only and not proof of malicious intent.",
                    detectedAt
            ));
        }

        return signals;
    }
}
