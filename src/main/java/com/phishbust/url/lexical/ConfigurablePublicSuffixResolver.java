package com.phishbust.url.lexical;

import com.phishbust.config.LexicalAnalysisProperties;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * Offline {@link PublicSuffixResolver} backed by the configurable
 * {@code phishbust.url-analysis.lexical.multi-part-public-suffixes} list.
 *
 * <p>Checks longest matching 3-label and 2-label configured public suffixes first, falling back
 * conservatively to 1 label (standard TLD) for unknown suffixes. Designed to be replaced cleanly
 * by a packaged Mozilla Public Suffix List (PSL) resource in a future release without changing
 * any lexical extractor.
 */
@Component
public class ConfigurablePublicSuffixResolver implements PublicSuffixResolver {

    private final Set<String> configuredMultiPartSuffixes;

    public ConfigurablePublicSuffixResolver(LexicalAnalysisProperties properties) {
        this.configuredMultiPartSuffixes = properties.multiPartPublicSuffixes().stream()
                .filter(s -> s != null && !s.isBlank())
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    @Override
    public int countPublicSuffixLabels(String normalizedHost) {
        if (normalizedHost == null || normalizedHost.isBlank()) {
            return 0;
        }
        String clean = normalizedHost.endsWith(".")
                ? normalizedHost.substring(0, normalizedHost.length() - 1)
                : normalizedHost;
        String[] labels = clean.toLowerCase(Locale.ROOT).split("\\.");
        if (labels.length <= 1) {
            return 0;
        }

        // Check longest matching configured multi-part public suffix (up to labels.length - 1)
        StringBuilder suffixBuilder = new StringBuilder(labels[labels.length - 1]);
        int matchedLabels = 1;
        for (int suffixLen = 2; suffixLen < labels.length; suffixLen++) {
            suffixBuilder.insert(0, '.').insert(0, labels[labels.length - suffixLen]);
            if (configuredMultiPartSuffixes.contains(suffixBuilder.toString())) {
                matchedLabels = suffixLen;
            }
        }
        return matchedLabels;
    }
}
