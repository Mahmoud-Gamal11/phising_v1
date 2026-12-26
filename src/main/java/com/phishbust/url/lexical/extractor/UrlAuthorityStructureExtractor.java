package com.phishbust.url.lexical.extractor;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.LexicalSignalExtractor;
import com.phishbust.url.lexical.ParsedUrl;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Inspects URL authority and structural anomalies such as embedded user-info credentials
 * or deceptive authority-like patterns embedded inside the path component.
 */
@Component
public class UrlAuthorityStructureExtractor implements LexicalSignalExtractor {

    public static final String URL_CONTAINS_USERINFO = "URL_CONTAINS_USERINFO";
    public static final String SUSPICIOUS_AUTHORITY_STRUCTURE = "SUSPICIOUS_AUTHORITY_STRUCTURE";

    @Override
    public int order() {
        return 70;
    }

    @Override
    public List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt) {
        List<SecuritySignal> signals = new ArrayList<>();

        if (parsedUrl.rawUserInfo() != null && !parsedUrl.rawUserInfo().isBlank()) {
            signals.add(new SecuritySignal(
                    URL_CONTAINS_USERINFO,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.HIGH,
                    "URL authority contains an embedded user-info segment (@), which is frequently abused to visually disguise the real destination host.",
                    detectedAt
            ));
        }

        String lowerPath = parsedUrl.rawPath().toLowerCase(Locale.ROOT);
        if (lowerPath.contains("http://") || lowerPath.contains("https://")) {
            signals.add(new SecuritySignal(
                    SUSPICIOUS_AUTHORITY_STRUCTURE,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.LOW,
                    "URL path contains an embedded HTTP/HTTPS URL scheme, which may indicate a deceptive redirect or authority-spoofing structure.",
                    detectedAt
            ));
        }

        return signals;
    }
}
