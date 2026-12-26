package com.phishbust.integration.threatintel.virustotal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.phishbust.config.VirusTotalProperties;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalAnalysisResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlReportResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlSubmissionResponse;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class VirusTotalClientMockHttpTest {

    private static final String TEST_API_KEY = "test-mock-key-never-real";

    private HttpServer server;
    private String baseUrl;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void submitsUrlSuccessfullyWithApiKeyHeaderAndFormBody() {
        AtomicReference<String> receivedApiKey = new AtomicReference<>();
        AtomicReference<String> receivedBody = new AtomicReference<>();

        server.createContext("/urls", exchange -> {
            receivedApiKey.set(exchange.getRequestHeaders().getFirst("x-apikey"));
            receivedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            writeJson(exchange, 200, "{\"data\":{\"type\":\"analysis\",\"id\":\"u-submit-123\"}}");
        });

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 1);
        VirusTotalUrlSubmissionResponse response = client.submitUrl("https://example.test/login?token=secret");

        assertThat(receivedApiKey.get()).isEqualTo(TEST_API_KEY);
        assertThat(receivedBody.get()).contains("url=https%3A%2F%2Fexample.test%2Flogin%3Ftoken%3Dsecret");
        assertThat(response.data().id()).isEqualTo("u-submit-123");
    }

    @Test
    void retrievesPendingAndCompletedAnalysisResponses() {
        server.createContext("/analyses/pending-id", exchange -> writeJson(
                exchange,
                200,
                "{\"data\":{\"id\":\"pending-id\",\"type\":\"analysis\",\"attributes\":{\"status\":\"queued\"}}}"
        ));
        server.createContext("/analyses/done-id", exchange -> writeJson(
                exchange,
                200,
                "{\"data\":{\"id\":\"done-id\",\"type\":\"analysis\",\"attributes\":{\"status\":\"completed\",\"date\":1735000000,\"stats\":{\"malicious\":3,\"suspicious\":1,\"harmless\":60,\"undetected\":10,\"timeout\":0}}}}"
        ));

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 0);

        VirusTotalAnalysisResponse pending = client.getAnalysis("pending-id");
        assertThat(pending.data().attributes().status()).isEqualTo("queued");

        VirusTotalAnalysisResponse completed = client.getAnalysis("done-id");
        assertThat(completed.data().attributes().status()).isEqualTo("completed");
        assertThat(completed.data().attributes().stats().malicious()).isEqualTo(3);
    }

    @Test
    void retrievesUrlReportAndReturnsEmptyOn404() {
        server.createContext("/urls/known-id", exchange -> writeJson(
                exchange,
                200,
                "{\"data\":{\"id\":\"known-id\",\"type\":\"url\",\"attributes\":{\"last_analysis_date\":1735000000,\"last_analysis_stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":70,\"undetected\":5,\"timeout\":0}}}}"
        ));
        server.createContext("/urls/unknown-id", exchange -> writeJson(
                exchange,
                404,
                "{\"error\":{\"code\":\"NotFoundError\",\"message\":\"URL not found\"}}"
        ));

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 0);

        Optional<VirusTotalUrlReportResponse> found = client.getUrlReport("known-id");
        assertThat(found).isPresent();
        assertThat(found.get().data().attributes().lastAnalysisStats().harmless()).isEqualTo(70);

        assertThat(client.getUrlReport("unknown-id")).isEmpty();
    }

    @Test
    void mapsInvalidApiKey401WithoutRetryingOrLeakingKey() {
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/urls", exchange -> {
            attempts.incrementAndGet();
            writeJson(exchange, 401, "{\"error\":{\"code\":\"WrongCredentialsError\"}}");
        });

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 2);

        assertThatThrownBy(() -> client.submitUrl("https://example.test"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .satisfies(ex -> {
                    ThreatIntelligenceException tie = (ThreatIntelligenceException) ex;
                    assertThat(tie.getErrorCode()).isEqualTo(ThreatIntelligenceErrorCode.INVALID_API_KEY);
                    assertThat(tie.getMessage()).doesNotContain(TEST_API_KEY);
                });
        assertThat(attempts.get()).isEqualTo(1);
    }

    @Test
    void mapsRateLimit429AndNeverRetries() {
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/urls", exchange -> {
            attempts.incrementAndGet();
            writeJson(exchange, 429, "{\"error\":{\"code\":\"QuotaExceededError\"}}");
        });

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 2);

        assertThatThrownBy(() -> client.submitUrl("https://example.test"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.RATE_LIMITED);
        assertThat(attempts.get()).isEqualTo(1);
    }

    @Test
    void doesNotRetryPostUrlSubmissionOn5xxOrTimeoutToPreventDuplicateScans() {
        AtomicInteger post5xxAttempts = new AtomicInteger();
        server.createContext("/urls", exchange -> {
            post5xxAttempts.incrementAndGet();
            writeJson(exchange, 503, "{\"error\":{\"message\":\"Temporary error\"}}");
        });

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 2);

        assertThatThrownBy(() -> client.submitUrl("https://example.test/no-retry"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.PROVIDER_SERVER_ERROR);
        assertThat(post5xxAttempts.get()).isEqualTo(1);
    }

    @Test
    void retriesServer5xxUpToConfiguredLimit() {
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/analyses/err-500", exchange -> {
            attempts.incrementAndGet();
            writeJson(exchange, 503, "{\"error\":{\"message\":\"Service unavailable\"}}");
        });

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 1);

        assertThatThrownBy(() -> client.getAnalysis("err-500"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.PROVIDER_SERVER_ERROR);
        assertThat(attempts.get()).isEqualTo(2);
    }

    @Test
    void handlesResponseTimeoutSafely() {
        server.createContext("/analyses/slow", exchange -> {
            try {
                Thread.sleep(600);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            writeJson(exchange, 200, "{\"data\":{\"id\":\"slow\"}}");
        });

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(1), Duration.ofMillis(150), 0);

        assertThatThrownBy(() -> client.getAnalysis("slow"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.RESPONSE_TIMEOUT);
    }

    @Test
    void handlesMalformedJsonPayloadWithoutRetrying() {
        AtomicInteger attempts = new AtomicInteger();
        server.createContext("/analyses/bad-json", exchange -> {
            attempts.incrementAndGet();
            writeJson(exchange, 200, "{not-valid-json");
        });

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 2);

        assertThatThrownBy(() -> client.getAnalysis("bad-json"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.MALFORMED_RESPONSE);
        assertThat(attempts.get()).isEqualTo(1);
    }

    @Test
    void mapsBadRequest400Forbidden403AndNotFound404WithoutRetrying() {
        server.createContext("/analyses/bad-400", exchange -> writeJson(exchange, 400, "{\"error\":{}}"));
        server.createContext("/analyses/forbidden-403", exchange -> writeJson(exchange, 403, "{\"error\":{}}"));
        server.createContext("/analyses/missing-404", exchange -> writeJson(exchange, 404, "{\"error\":{}}"));

        VirusTotalClient client = createClient(TEST_API_KEY, Duration.ofSeconds(2), Duration.ofSeconds(2), 1);

        assertThatThrownBy(() -> client.getAnalysis("bad-400"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.BAD_REQUEST);

        assertThatThrownBy(() -> client.getAnalysis("forbidden-403"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.ACCESS_FORBIDDEN);

        assertThatThrownBy(() -> client.getAnalysis("missing-404"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.NOT_FOUND);
    }

    @Test
    void handlesConnectionTimeoutSafely() {
        // 192.0.2.1 (TEST-NET-1, RFC 5737) is non-routable and triggers a connect timeout.
        VirusTotalProperties properties = new VirusTotalProperties(
                true,
                "http://192.0.2.1:81",
                TEST_API_KEY,
                Duration.ofMillis(150),
                Duration.ofMillis(300),
                Duration.ofSeconds(5),
                6,
                0,
                Duration.ofMillis(50)
        );
        VirusTotalClient client = new VirusTotalClient(properties);

        assertThatThrownBy(() -> client.getAnalysis("any-id"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isIn(ThreatIntelligenceErrorCode.CONNECTION_TIMEOUT, ThreatIntelligenceErrorCode.RESPONSE_TIMEOUT,
                        ThreatIntelligenceErrorCode.PROVIDER_SERVER_ERROR);
    }

    @Test
    void failsFastWhenApiKeyIsMissing() {
        VirusTotalClient client = createClient("", Duration.ofSeconds(1), Duration.ofSeconds(1), 0);

        assertThatThrownBy(() -> client.submitUrl("https://example.test"))
                .isInstanceOf(ThreatIntelligenceException.class)
                .extracting(ex -> ((ThreatIntelligenceException) ex).getErrorCode())
                .isEqualTo(ThreatIntelligenceErrorCode.CONFIGURATION_ERROR);
    }

    private VirusTotalClient createClient(
            String apiKey,
            Duration connectTimeout,
            Duration responseTimeout,
            int maxRetries
    ) {
        VirusTotalProperties properties = new VirusTotalProperties(
                true,
                baseUrl,
                apiKey,
                connectTimeout,
                responseTimeout,
                Duration.ofSeconds(5),
                6,
                maxRetries,
                Duration.ofMillis(50)
        );
        return new VirusTotalClient(properties);
    }

    private void writeJson(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
