package com.phishbust.config;

import io.netty.channel.ChannelOption;
import io.netty.handler.timeout.ReadTimeoutHandler;
import io.netty.handler.timeout.WriteTimeoutHandler;
import java.util.concurrent.TimeUnit;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.netty.http.client.HttpClient;

/**
 * Configures the shared {@link WebClient.Builder} with standardized connect, read,
 * write, and response timeouts for future external HTTP integrations.
 */
@Configuration
public class HttpClientConfig {

    @Bean
    public WebClient.Builder phishBustWebClientBuilder(HttpClientProperties properties) {
        int connectTimeoutMs = Math.toIntExact(properties.connectTimeout().toMillis());
        long readTimeoutMs = properties.readTimeout().toMillis();
        long writeTimeoutMs = properties.writeTimeout().toMillis();

        HttpClient httpClient = HttpClient.create()
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, connectTimeoutMs)
                .responseTimeout(properties.responseTimeout())
                .doOnConnected(conn -> conn
                        .addHandlerLast(new ReadTimeoutHandler(readTimeoutMs, TimeUnit.MILLISECONDS))
                        .addHandlerLast(new WriteTimeoutHandler(writeTimeoutMs, TimeUnit.MILLISECONDS)));

        return WebClient.builder()
                .clientConnector(new ReactorClientHttpConnector(httpClient));
    }
}
