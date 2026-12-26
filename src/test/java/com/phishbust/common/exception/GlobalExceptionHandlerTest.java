package com.phishbust.common.exception;

import static org.assertj.core.api.Assertions.assertThat;

import com.phishbust.common.response.ApiErrorResponse;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

class GlobalExceptionHandlerTest {

    private final GlobalExceptionHandler handler = new GlobalExceptionHandler();

    @Test
    void handlesResourceNotFoundExceptionWith404() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/urls/123");
        ResponseEntity<ApiErrorResponse> response = handler.handlePhishBustException(
                new ResourceNotFoundException("Analysis record not found."),
                request
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().code()).isEqualTo("RESOURCE_NOT_FOUND");
        assertThat(response.getBody().path()).isEqualTo("/api/v1/urls/123");
    }

    @Test
    void handlesExternalServiceExceptionWith502() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/urls/analyze");
        ResponseEntity<ApiErrorResponse> response = handler.handlePhishBustException(
                new ExternalServiceException("Threat intelligence provider timed out."),
                request
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_GATEWAY);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().code()).isEqualTo("EXTERNAL_SERVICE_ERROR");
    }

    @Test
    void handlesUnexpectedExceptionWithoutLeakingInternalDetails() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/urls/analyze");
        ResponseEntity<ApiErrorResponse> response = handler.handleUnexpectedException(
                new RuntimeException("Sensitive internal SQL detail"),
                request
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().code()).isEqualTo("INTERNAL_SERVER_ERROR");
        assertThat(response.getBody().message()).doesNotContain("Sensitive internal SQL detail");
    }
}
