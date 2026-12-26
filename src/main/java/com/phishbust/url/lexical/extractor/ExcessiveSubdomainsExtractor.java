package com.phishbust.url.lexical.extractor;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.LexicalAnalysisProperties;
import com.phishbust.url.domain.enums.SignalSeverity;
import com.phishbust.url.domain.model.SecuritySignal;
import com.phishbust.url.lexical.ConfigurablePublicSuffixResolver;
import com.phishbust.url.lexical.LexicalSignalExtractor;
import com.phishbust.url.lexical.ParsedUrl;
import com.phishbust.url.lexical.PublicSuffixResolver;
import java.time.Instant;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Detects unusually deep subdomain structures while delegating public suffix detection to a
 * replaceable {@link PublicSuffixResolver} so multi-part public suffixes (e.g., {@code co.uk},
 * {@code com.au}) are not counted as ordinary subdomain labels.
 */
@Component
public class ExcessiveSubdomainsExtractor implements LexicalSignalExtractor {

    public static final String SIGNAL_CODE = "EXCESSIVE_SUBDOMAINS";

    private final LexicalAnalysisProperties properties;
    private final PublicSuffixResolver publicSuffixResolver;

    @Autowired
    public ExcessiveSubdomainsExtractor(
            LexicalAnalysisProperties properties,
            PublicSuffixResolver publicSuffixResolver
    ) {
        this.properties = properties;
        this.publicSuffixResolver = publicSuffixResolver;
    }

    public ExcessiveSubdomainsExtractor(LexicalAnalysisProperties properties) {
        this(properties, new ConfigurablePublicSuffixResolver(properties));
    }

    @Override
    public int order() {
        return 40;
    }

    @Override
    public List<SecuritySignal> extract(ParsedUrl parsedUrl, Instant detectedAt) {
        String host = parsedUrl.host();
        if (parsedUrl.ipv6Literal() || IpAddressHostExtractor.isIpv4Literal(host) || "localhost".equals(host)) {
            return List.of();
        }

        String normalizedHost = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        String[] labels = normalizedHost.split("\\.");
        if (labels.length <= 2) {
            return List.of();
        }

        int publicSuffixLabels = publicSuffixResolver.countPublicSuffixLabels(normalizedHost);
        // Subtract public suffix labels + 1 registrable domain label
        int subdomainCount = Math.max(0, labels.length - publicSuffixLabels - 1);
        int threshold = properties.maxSubdomainCount();

        if (subdomainCount > threshold) {
            return List.of(new SecuritySignal(
                    SIGNAL_CODE,
                    AnalysisSource.LEXICAL_ANALYSIS,
                    SignalSeverity.MEDIUM,
                    "Hostname contains " + subdomainCount + " subdomain levels, exceeding the configured threshold of "
                            + threshold + ".",
                    detectedAt
            ));
        }

        return List.of();
    }
}
