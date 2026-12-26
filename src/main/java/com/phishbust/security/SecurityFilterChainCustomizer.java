package com.phishbust.security;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;

/**
 * Extension point for plugging future production authentication mechanisms
 * (such as JWT / OAuth2 Resource Server or short-lived token verification) into
 * {@link ProdSecurityConfig} without embedding static secrets in browser extensions.
 */
@FunctionalInterface
public interface SecurityFilterChainCustomizer {

    void customize(HttpSecurity http) throws Exception;
}
