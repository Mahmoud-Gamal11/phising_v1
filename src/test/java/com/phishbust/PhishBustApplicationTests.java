package com.phishbust;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.config.CorsProperties;
import com.phishbust.config.HttpClientProperties;
import com.phishbust.config.RateLimitProperties;
import com.phishbust.config.UrlAnalysisProperties;
import com.phishbust.config.VirusTotalProperties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.reactive.function.client.WebClient;

@SpringBootTest
@ActiveProfiles("test")
class PhishBustApplicationTests {

    @Autowired
    private VirusTotalProperties virusTotalProperties;

    @Autowired
    private UrlAnalysisProperties urlAnalysisProperties;

    @Autowired
    private HttpClientProperties httpClientProperties;

    @Autowired
    private RateLimitProperties rateLimitProperties;

    @Autowired
    private CorsProperties corsProperties;

    @Autowired
    private WebClient.Builder webClientBuilder;

    @Test
    void contextLoadsWithFlywaySchemaAndConfigurationProperties() {
        assertThat(virusTotalProperties.baseUrl()).isEqualTo("https://www.virustotal.com/api/v3");
        assertThat(urlAnalysisProperties.cacheTtl()).isPositive();
        assertThat(httpClientProperties.connectTimeout()).isPositive();
        assertThat(rateLimitProperties.requestsPerMinute()).isPositive();
        assertThat(corsProperties.allowedOrigins()).contains("http://localhost:3000");
        assertThat(webClientBuilder).isNotNull();
    }
}
