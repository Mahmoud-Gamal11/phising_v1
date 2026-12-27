package com.phishbust.config;

import java.util.concurrent.ThreadPoolExecutor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

/**
 * Configures the bounded Spring-managed {@link ThreadPoolTaskExecutor} for asynchronous
 * URL analysis execution with explicit thread naming, graceful shutdown, and fail-fast
 * {@link ThreadPoolExecutor.AbortPolicy} rejection on queue saturation.
 */
@Configuration
public class AsyncExecutionConfig {

    public static final String URL_ANALYSIS_EXECUTOR = "urlAnalysisTaskExecutor";

    @Bean(name = URL_ANALYSIS_EXECUTOR)
    public ThreadPoolTaskExecutor urlAnalysisTaskExecutor(AsyncAnalysisProperties properties) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(properties.corePoolSize());
        executor.setMaxPoolSize(properties.maxPoolSize());
        executor.setQueueCapacity(properties.queueCapacity());
        executor.setThreadNamePrefix(properties.threadNamePrefix());
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(properties.awaitTerminationSeconds());
        // Never run slow external HTTP I/O on Tomcat request threads; fail fast so caller persists FAILED cleanly.
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.AbortPolicy());
        executor.initialize();
        return executor;
    }
}
