package com.phishbust.url.lexical;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.config.LexicalAnalysisProperties;
import java.util.List;
import org.junit.jupiter.api.Test;

class PublicSuffixResolverTest {

    @Test
    void resolvesSingleLabelMultiPartCustomAndUnknownSuffixesConservatively() {
        LexicalAnalysisProperties props = new LexicalAnalysisProperties(
                true, 100, 3, 50, 3, 5, 0.15,
                LexicalAnalysisProperties.DEFAULT_KEYWORDS,
                List.of("co.uk", "com.au", "k12.ma.us", "pvt.k12.ma.us")
        );
        PublicSuffixResolver resolver = new ConfigurablePublicSuffixResolver(props);

        assertThat(resolver.countPublicSuffixLabels("example.com")).isEqualTo(1);
        assertThat(resolver.countPublicSuffixLabels("www.bbc.co.uk")).isEqualTo(2);
        assertThat(resolver.countPublicSuffixLabels("portal.gov.com.au")).isEqualTo(2);
        assertThat(resolver.countPublicSuffixLabels("district.k12.ma.us")).isEqualTo(3);
        assertThat(resolver.countPublicSuffixLabels("school.pvt.k12.ma.us")).isEqualTo(4);
        assertThat(resolver.countPublicSuffixLabels("app.example.unknownnewtld")).isEqualTo(1);
        assertThat(resolver.countPublicSuffixLabels("localhost")).isEqualTo(0);
        assertThat(resolver.countPublicSuffixLabels("example.co.uk.")).isEqualTo(2);
    }
}
