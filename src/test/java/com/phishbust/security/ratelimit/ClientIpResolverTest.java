package com.phishbust.security.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.config.RateLimitProperties;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientIpResolverTest {

    @Test
    void ignoresSpoofedXForwardedForWhenProxyTrustIsDisabled() {
        ClientIpResolver resolver = new ClientIpResolver(
                new RateLimitProperties(true, 60, 20, 1000, false, List.of("127.0.0.1"))
        );

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        request.addHeader("X-Forwarded-For", "203.0.113.99");

        assertThat(resolver.resolveClientIp(request)).isEqualTo("127.0.0.1");
    }

    @Test
    void ignoresXForwardedForFromUntrustedRemoteAddress() {
        ClientIpResolver resolver = new ClientIpResolver(
                new RateLimitProperties(true, 60, 20, 1000, true, List.of("10.0.0.10"))
        );

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("198.51.100.42");
        request.addHeader("X-Forwarded-For", "203.0.113.99");

        assertThat(resolver.resolveClientIp(request)).isEqualTo("198.51.100.42");
    }

    @Test
    void usesLeftmostValidForwardedIpv4OrIpv6WhenComingFromTrustedProxy() {
        ClientIpResolver resolver = new ClientIpResolver(
                new RateLimitProperties(true, 60, 20, 1000, true, List.of("10.0.0.10"))
        );

        MockHttpServletRequest ipv4Req = new MockHttpServletRequest();
        ipv4Req.setRemoteAddr("10.0.0.10");
        ipv4Req.addHeader("X-Forwarded-For", "203.0.113.55, 10.0.0.10");
        assertThat(resolver.resolveClientIp(ipv4Req)).isEqualTo("203.0.113.55");

        MockHttpServletRequest ipv6Req = new MockHttpServletRequest();
        ipv6Req.setRemoteAddr("10.0.0.10");
        ipv6Req.addHeader("X-Forwarded-For", "2001:db8::42, 10.0.0.10");
        assertThat(resolver.resolveClientIp(ipv6Req)).isEqualTo("2001:db8::42");
    }

    @Test
    void fallsBackToRemoteAddrWhenForwardedHeaderIsMalformed() {
        ClientIpResolver resolver = new ClientIpResolver(
                new RateLimitProperties(true, 60, 20, 1000, true, List.of("10.0.0.10"))
        );

        for (String malformed : List.of("not-an-ip", "999.999.999.999", "1.2.3.4;drop", "a".repeat(100))) {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.setRemoteAddr("10.0.0.10");
            req.addHeader("X-Forwarded-For", malformed);
            assertThat(resolver.resolveClientIp(req)).isEqualTo("10.0.0.10");
        }
    }
}
