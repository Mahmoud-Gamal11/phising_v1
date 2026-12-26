package com.phishbust.security;

import com.phishbust.security.ratelimit.ApiRateLimitFilter;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfigurationSource;

/**
 * Default / production Spring Security configuration active whenever the {@code dev} profile
 * is not enabled.
 *
 * <p>Enforces stateless authentication by default for all API routes while exposing only
 * liveness/readiness health endpoints. Future authentication mechanisms (e.g., OAuth2/JWT or
 * short-lived extension tokens — never static API secrets embedded in a browser extension)
 * can be registered via {@link SecurityFilterChainCustomizer} beans.
 */
@Configuration
@EnableWebSecurity
@Profile("!dev")
public class ProdSecurityConfig {

    private final CorsConfigurationSource corsConfigurationSource;
    private final SecurityAuthenticationEntryPoint authenticationEntryPoint;
    private final SecurityAccessDeniedHandler accessDeniedHandler;
    private final ApiRateLimitFilter apiRateLimitFilter;
    private final List<SecurityFilterChainCustomizer> customizers;

    public ProdSecurityConfig(
            CorsConfigurationSource corsConfigurationSource,
            SecurityAuthenticationEntryPoint authenticationEntryPoint,
            SecurityAccessDeniedHandler accessDeniedHandler,
            ApiRateLimitFilter apiRateLimitFilter,
            List<SecurityFilterChainCustomizer> customizers
    ) {
        this.corsConfigurationSource = corsConfigurationSource;
        this.authenticationEntryPoint = authenticationEntryPoint;
        this.accessDeniedHandler = accessDeniedHandler;
        this.apiRateLimitFilter = apiRateLimitFilter;
        this.customizers = customizers;
    }

    @Bean
    public SecurityFilterChain prodSecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .addFilterBefore(apiRateLimitFilter, UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                        .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .anyRequest().authenticated());

        for (SecurityFilterChainCustomizer customizer : customizers) {
            customizer.customize(http);
        }

        return http.build();
    }
}
