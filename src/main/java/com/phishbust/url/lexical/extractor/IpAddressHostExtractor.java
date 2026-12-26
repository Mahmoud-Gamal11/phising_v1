package com.phishbust.url.lexical.extractor;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.LexicalSignalExtractor;
import com.phishbust.url.lexical.ParsedUrl;
import java.time.Instant;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Detects URLs whose hostname is a direct IPv4 or IPv6 literal without performing DNS lookups.
 */
@Component
public class IpAddressHostExtractor implements LexicalSignalExtractor {

    public static final String SIGNAL_CODE = "IP_ADDRESS_HOST";

    @Override
    public int order() {
        return 10;
    }

    @Override
    public List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt) {
        if (parsedUrl.ipv6Literal()) {
            return List.of(new SecuritySignal(
                    SIGNAL_CODE,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.MEDIUM,
                    "URL uses a direct IPv6 address literal instead of a domain name.",
                    detectedAt
            ));
        }

        if (isIpv4Literal(parsedUrl.host())) {
            return List.of(new SecuritySignal(
                    SIGNAL_CODE,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.MEDIUM,
                    "URL uses a direct IPv4 address literal instead of a domain name.",
                    detectedAt
            ));
        }

        return List.of();
    }

    static boolean isIpv4Literal(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            int value = 0;
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
                value = value * 10 + (c - '0');
            }
            if (value > 255) {
                return false;
            }
        }
        return true;
    }
}
