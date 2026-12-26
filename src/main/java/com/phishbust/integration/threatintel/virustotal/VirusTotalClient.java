package com.phishbust.integration.threatintel.virustotal;

import com.phishbust.common.enums.AnalysisSource;
import com.phishbust.config.VirusTotalProperties;
import com.phishbust.integration.threatintel.ThreatIntelligenceErrorCode;
import com.phishbust.integration.threatintel.ThreatIntelligenceException;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalAnalysisResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlReportResponse;
import com.phishbust.integration.threatintel.virustotal.dto.VirusTotalUrlSubmissionResponse;
import io.netty.channel.ChannelOption;
import io.netty.channel.ConnectTimeoutException;
import io.netty.handler.timeout.ReadTimeoutException;
import io.netty.handler.timeout.ReadTimeoutHandler;
import io.netty.handler.timeout.WriteTimeoutHandler;
import java.net.URI;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.codec.DecodingException;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;
import reactor.util.retry.Retry;

/**
 * Low-level HTTP client for VirusTotal API v3 using Spring {@link WebClient}.
 *
 * <p>Security and reliability guarantees:
 * <ul>
 *   <li>API key is sent via {@code x-apikey} header and never logged or exposed in exceptions.</li>
 *   <li>Submitted URLs are sanitized to {@code scheme://host} before logging so query strings
 *       or sensitive path segments are never written to logs.</li>
 *   <li>HTTP 429 (rate limit), 4xx errors, and malformed payloads are never retried.</li>
 *   <li>{@code POST /urls} submissions are never automatically retried to prevent duplicate scans
 *       after an ambiguous timeout or 5xx response.</li>
 *   <li>Only idempotent {@code GET} requests use bounded retry on transient 5xx and timeout failures.</li>
 * </ul>
 */
@Component
public class VirusTotalClient {

    private static final Logger log = LoggerFactory.getLogger(VirusTotalClient.class);
    private static final String API_KEY_HEADER = "x-apikey";

    private final WebClient webClient;
    private final VirusTotalProperties properties;

    public VirusTotalClient(VirusTotalProperties properties) {
        this.properties = properties;
        this.webClient = buildWebClient(properties);
    }

    /**
     * Submits a URL to {@code POST /urls} using {@code application/x-www-form-urlencoded}.
     *
     * <p>Automatic retries are intentionally disabled for this non-idempotent POST operation
     * because a timeout or 5xx may occur after VirusTotal has already accepted the scan.
     */
    public VirusTotalUrlSubmissionResponse submitUrl(String url) {
        ensureApiKeyPresent();
        log.debug("Submitting URL host '{}' to VirusTotal for analysis", sanitizeUrlForLog(url));

        Mono<VirusTotalUrlSubmissionResponse> request = webClient.post()
                .uri("/urls")
                .header(API_KEY_HEADER, properties.apiKey())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .body(BodyInserters.fromFormData("url", url))
                .exchangeToMono(response -> handleResponse(response, VirusTotalUrlSubmissionResponse.class, false))
                .onErrorMap(this::translateThrowable);

        VirusTotalUrlSubmissionResponse body = request.block();
        if (body == null) {
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.MALFORMED_RESPONSE,
                    "VirusTotal returned an empty body for URL submission."
            );
        }
        return body;
    }

    /**
     * Retrieves analysis status and detection stats from {@code GET /analyses/{id}}.
     */
    public VirusTotalAnalysisResponse getAnalysis(String analysisId) {
        ensureApiKeyPresent();
        log.debug("Fetching VirusTotal analysis status for id '{}'", analysisId);

        Mono<VirusTotalAnalysisResponse> request = webClient.get()
                .uri("/analyses/{id}", analysisId)
                .header(API_KEY_HEADER, properties.apiKey())
                .accept(MediaType.APPLICATION_JSON)
                .exchangeToMono(response -> handleResponse(response, VirusTotalAnalysisResponse.class, false))
                .onErrorMap(this::translateThrowable);

        VirusTotalAnalysisResponse body = applySafeRetry(request).block();
        if (body == null) {
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.MALFORMED_RESPONSE,
                    "VirusTotal returned an empty body for analysis lookup."
            );
        }
        return body;
    }

    /**
     * Retrieves an existing URL report from {@code GET /urls/{id}}, returning
     * {@link Optional#empty()} when VirusTotal responds with HTTP 404.
     */
    public Optional<VirusTotalUrlReportResponse> getUrlReport(String encodedUrlId) {
        ensureApiKeyPresent();
        log.debug("Fetching existing VirusTotal URL report");

        Mono<VirusTotalUrlReportResponse> request = webClient.get()
                .uri("/urls/{id}", encodedUrlId)
                .header(API_KEY_HEADER, properties.apiKey())
                .accept(MediaType.APPLICATION_JSON)
                .exchangeToMono(response -> handleResponse(response, VirusTotalUrlReportResponse.class, true))
                .onErrorMap(this::translateThrowable);

        return Optional.ofNullable(applySafeRetry(request).block());
    }

    private <T> Mono<T> handleResponse(
            ClientResponse response,
            Class<T> responseType,
            boolean emptyOnNotFound
    ) {
        HttpStatusCode status = response.statusCode();
        if (status.is2xxSuccessful()) {
            return response.bodyToMono(responseType)
                    .switchIfEmpty(Mono.error(new ThreatIntelligenceException(
                            AnalysisSource.VIRUSTOTAL,
                            ThreatIntelligenceErrorCode.MALFORMED_RESPONSE,
                            "VirusTotal returned an empty response body."
                    )));
        }

        if (emptyOnNotFound && status.value() == 404) {
            return response.releaseBody().then(Mono.empty());
        }

        return response.releaseBody()
                .then(Mono.error(mapHttpErrorStatus(status)));
    }

    private ThreatIntelligenceException mapHttpErrorStatus(HttpStatusCode status) {
        int code = status.value();
        return switch (code) {
            case 400 -> new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.BAD_REQUEST,
                    "Threat intelligence provider rejected the request as invalid."
            );
            case 401 -> new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.INVALID_API_KEY,
                    "Threat intelligence provider rejected the configured API credentials."
            );
            case 403 -> new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.ACCESS_FORBIDDEN,
                    "Threat intelligence provider denied access to the requested resource."
            );
            case 404 -> new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.NOT_FOUND,
                    "Requested analysis was not found by the threat intelligence provider."
            );
            case 429 -> new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.RATE_LIMITED,
                    "Threat intelligence provider rate limit exceeded."
            );
            default -> {
                if (status.is5xxServerError()) {
                    yield new ThreatIntelligenceException(
                            AnalysisSource.VIRUSTOTAL,
                            ThreatIntelligenceErrorCode.PROVIDER_SERVER_ERROR,
                            "Threat intelligence provider encountered a server error."
                    );
                }
                yield new ThreatIntelligenceException(
                        AnalysisSource.VIRUSTOTAL,
                        ThreatIntelligenceErrorCode.UNEXPECTED_ERROR,
                        "Threat intelligence provider returned an unexpected HTTP status."
                );
            }
        };
    }

    private Throwable translateThrowable(Throwable error) {
        if (error instanceof ThreatIntelligenceException) {
            return error;
        }
        if (hasCause(error, ConnectTimeoutException.class)) {
            return new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.CONNECTION_TIMEOUT,
                    "Timed out while connecting to the threat intelligence provider."
            );
        }
        if (hasCause(error, ReadTimeoutException.class) || hasCause(error, TimeoutException.class)) {
            return new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.RESPONSE_TIMEOUT,
                    "Timed out waiting for a response from the threat intelligence provider."
            );
        }
        if (error instanceof DecodingException || hasCause(error, DecodingException.class)) {
            return new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.MALFORMED_RESPONSE,
                    "Failed to parse response payload from the threat intelligence provider."
            );
        }
        if (error instanceof WebClientRequestException) {
            return new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.PROVIDER_SERVER_ERROR,
                    "Failed to communicate with the threat intelligence provider."
            );
        }
        return new ThreatIntelligenceException(
                AnalysisSource.VIRUSTOTAL,
                ThreatIntelligenceErrorCode.UNEXPECTED_ERROR,
                "Unexpected error during threat intelligence request."
        );
    }

    private <T> Mono<T> applySafeRetry(Mono<T> source) {
        int maxRetries = properties.maxRetries();
        if (maxRetries <= 0) {
            return source;
        }
        return source.retryWhen(Retry.backoff(maxRetries, properties.retryBackoff())
                .filter(ex -> ex instanceof ThreatIntelligenceException tie && tie.isRetryable())
                .onRetryExhaustedThrow((spec, signal) -> signal.failure()));
    }

    private void ensureApiKeyPresent() {
        if (properties.apiKey() == null || properties.apiKey().isBlank()) {
            throw new ThreatIntelligenceException(
                    AnalysisSource.VIRUSTOTAL,
                    ThreatIntelligenceErrorCode.CONFIGURATION_ERROR,
                    "VirusTotal API key is not configured."
            );
        }
    }

    private WebClient buildWebClient(VirusTotalProperties props) {
        int connectTimeoutMs = Math.toIntExact(props.connectTimeout().toMillis());
        long responseTimeoutMs = props.responseTimeout().toMillis();

        HttpClient httpClient = HttpClient.create()
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, connectTimeoutMs)
                .responseTimeout(props.responseTimeout())
                .doOnConnected(conn -> conn
                        .addHandlerLast(new ReadTimeoutHandler(responseTimeoutMs, TimeUnit.MILLISECONDS))
                        .addHandlerLast(new WriteTimeoutHandler(responseTimeoutMs, TimeUnit.MILLISECONDS)));

        return WebClient.builder()
                .baseUrl(props.baseUrl())
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .build();
    }

    private boolean hasCause(Throwable error, Class<? extends Throwable> targetType) {
        Throwable current = error;
        while (current != null) {
            if (targetType.isInstance(current)) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private String sanitizeUrlForLog(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl);
            if (uri.getScheme() != null && uri.getHost() != null) {
                return uri.getScheme() + "://" + uri.getHost();
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to redacted placeholder
        }
        return "<redacted-url>";
    }
}
